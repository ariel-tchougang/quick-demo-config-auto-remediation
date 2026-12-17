"""Tests of the scripts with a fake AWS CLI (tests/fake_aws.py, no AWS call), in bash and in PowerShell.

    python -m unittest discover -s tests -v

Needs boto3 or jmespath. The bash tests need bash (Linux, CloudShell, Git Bash); the PowerShell tests run
on Windows only. Each run first checks that "aws" is the fake one.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fake_aws import LOG, ROOT  # noqa: E402

FAKE = ROOT / "tests" / "fake_aws.py"
PS_NAMES = {"--profile": "-AwsProfile", "--region": "-Region", "--stack-name": "-StackName",
            "--recorder": "-Recorder", "--trail": "-Trail", "--email": "-Email", "--fast-robot": "-FastRobot",
            "--port": "-Port", "--watch-minutes": "-WatchMinutes"}


def calls():
    return LOG.read_text(encoding="utf-8").splitlines() if LOG.exists() else []


def deploy_call():
    found = [c for c in calls() if c.startswith("cloudformation deploy")]
    assert len(found) == 1, found
    return found[0]


class Scripts:
    """The same tests for both shells. A subclass says how to run a script."""

    shell = None

    def setUp(self):
        self.bin = tempfile.mkdtemp()
        LOG.unlink(missing_ok=True)
        self.extra_env = {}

    def tearDown(self):
        shutil.rmtree(self.bin, ignore_errors=True)

    def env(self, **fake):
        env = {k: v for k, v in os.environ.items() if not k.startswith("FAKE_")}
        env["PATH"] = self.bin + os.pathsep + env["PATH"]
        env["DOOR_POLL_SECONDS"] = "0"
        env.update(fake)
        return env

    def run_script(self, script, *args, ok=True, **fake):
        run = self.run_in_shell(script, list(args), self.env(**fake))
        output = run.stdout + run.stderr
        if ok:
            self.assertEqual(run.returncode, 0, output)
        else:
            self.assertNotEqual(run.returncode, 0, output)
        return output

    # --- deploy ------------------------------------------------------------------------------------
    def test_deploy_in_a_fresh_account_creates_recorder_and_trail(self):
        out = self.run_script("deploy", "--region", "eu-west-3", "--profile", "training", "--email",
                              "trainer@example.com", "--fast-robot", "off")
        call = deploy_call()
        for part in ["--stack-name self-closing-door", "--capabilities CAPABILITY_IAM",
                     "Application=quick-demo-config-auto-remediation", "CreateRecorder=true", "CreateTrail=true",
                     "NotificationEmail=trainer@example.com", "FastRobotState=DISABLED",
                     "--region eu-west-3", "--profile training"]:
            self.assertIn(part, call)
        self.assertIn("none in eu-west-3 -> the stack creates one", out)
        self.assertIn("CloudTrail trail: none logs in eu-west-3", out)
        self.assertIn("confirm the subscription sent to trainer@example.com", out)
        self.assertIn("#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fself-closing-door-fast-robot", out)
        self.assertIn("#SecurityGroup:groupId=sg-0door0000000000a", out)
        self.assertIn("resourceId=sg-0door0000000000a&resourceType=AWS::EC2::SecurityGroup", out)

    def test_deploy_reuses_a_recorder_that_records_everything_and_a_logging_trail(self):
        out = self.run_script("deploy", FAKE_RECORDER="all", FAKE_TRAILS="multi")
        call = deploy_call()
        self.assertIn("CreateRecorder=false", call)
        self.assertIn("CreateTrail=false", call)
        self.assertNotIn("NotificationEmail", call)
        self.assertNotIn("FastRobotState", call)
        self.assertIn("default exists and records security groups -> reused, left untouched", out)
        self.assertIn("CloudTrail trail: org-audit logs in eu-west-1 -> reused", out)
        self.assertNotIn("WARNING", out)

    def test_deploy_reuses_an_inclusion_recorder_with_security_groups(self):
        self.run_script("deploy", FAKE_RECORDER="include", FAKE_TRAILS="multi")
        self.assertIn("CreateRecorder=false", deploy_call())

    def test_deploy_refuses_a_recorder_without_security_groups(self):
        for kind in ["include-no-sg", "exclude-sg"]:
            LOG.unlink(missing_ok=True)
            out = self.run_script("deploy", ok=False, FAKE_RECORDER=kind)
            self.assertIn("does not record AWS::EC2::SecurityGroup", out, kind)
            self.assertFalse(any(c.startswith("cloudformation deploy") for c in calls()), kind)

    def test_deploy_warns_about_daily_recording_missing_compliance_history_and_stopped_recorder(self):
        for kind, warning in [("daily", "records security groups DAILY"),
                              ("include-no-compliance", "no compliance events"),
                              ("stopped", "is not recording")]:
            LOG.unlink(missing_ok=True)
            out = self.run_script("deploy", FAKE_RECORDER=kind, FAKE_TRAILS="multi")
            self.assertIn(warning, out, kind)
            self.assertIn("CreateRecorder=false", deploy_call(), kind)

    def test_deploy_stops_on_a_delivery_channel_without_recorder(self):
        out = self.run_script("deploy", ok=False, FAKE_CHANNEL="orphan")
        self.assertIn("A delivery channel (default) exists without a recorder", out)

    def test_deploy_recorder_overrides(self):
        out = self.run_script("deploy", "--recorder", "create", ok=False, FAKE_RECORDER="all")
        self.assertIn("Only one per account and Region", out)
        LOG.unlink(missing_ok=True)
        out = self.run_script("deploy", "--recorder", "reuse", ok=False)
        self.assertIn("there is no AWS Config recorder", out)

    def test_redeploy_keeps_what_the_stack_created(self):
        self.run_script("deploy", FAKE_STACK="own", FAKE_RECORDER="include")
        self.assertIn("CreateRecorder=true", deploy_call())
        self.assertIn("CreateTrail=true", deploy_call())
        self.assertFalse(any(c.startswith("configservice describe-configuration-recorders") for c in calls()))

    def test_deploy_trail_cases(self):
        out = self.run_script("deploy", FAKE_RECORDER="all", FAKE_TRAILS="org-unknown")
        self.assertIn("CreateTrail=false", deploy_call())
        self.assertRegex(out, r"status cannot be read\s+\(organization trail\?\)")  # PowerShell wraps warnings
        LOG.unlink(missing_ok=True)
        self.run_script("deploy", FAKE_RECORDER="all", FAKE_TRAILS="home-stopped")
        self.assertIn("CreateTrail=true", deploy_call())
        # the trail of another Region is not asked for its status
        self.assertFalse(any("trail/elsewhere" in c for c in calls()))
        LOG.unlink(missing_ok=True)
        self.run_script("deploy", "--trail", "create", FAKE_RECORDER="all", FAKE_TRAILS="multi")
        self.assertIn("CreateTrail=true", deploy_call())
        self.assertFalse(any(c.startswith("cloudtrail") for c in calls()))

    def test_deploy_rejects_bad_options(self):
        self.run_script("deploy", "--email", "not-an-address", ok=False)
        self.run_script("deploy", "--fast-robot", "maybe", ok=False)
        self.assertEqual(calls(), [])

    # --- robot, open-door, status --------------------------------------------------------------------
    def test_robot_switch(self):
        out = self.run_script("robot", "off", FAKE_STACK="reused")
        self.assertIn("events disable-rule --name self-closing-door-fast-robot", " | ".join(calls()))
        self.assertIn("Fast robot OFF", out)
        out = self.run_script("robot", "on", FAKE_STACK="reused")
        self.assertIn("Fast robot ON", out)
        LOG.unlink()
        out = self.run_script("robot", "status", FAKE_STACK="reused", FAKE_ROBOT="DISABLED")
        self.assertIn("Fast robot OFF", out)

    def test_open_door_times_the_robot(self):
        out = self.run_script("open-door", FAKE_STACK="reused", FAKE_OPEN_POLLS="2")
        self.assertRegex(out, r"\d\d:\d\d:\d\d UTC  Door OPEN: sgr-0open, tcp 22 from 0\.0\.0\.0/0 on sg-0door0000000000a \(fast robot: ENABLED\)")
        self.assertRegex(out, r"Door CLOSED after \d+ s")
        self.assertIn("Fast robot was ON", out)
        self.assertEqual(sum(c.startswith("ec2 describe-security-group-rules") for c in calls()), 3)

    def test_open_door_with_the_fast_robot_off_and_rdp(self):
        out = self.run_script("open-door", "--port", "3389", FAKE_STACK="reused", FAKE_ROBOT="DISABLED")
        self.assertIn("tcp 3389 from 0.0.0.0/0", out)
        self.assertIn("the compliance robot closed it", out)

    def test_open_door_without_watching(self):
        out = self.run_script("open-door", "--watch-minutes", "0", FAKE_STACK="reused")
        self.assertIn("Not watching", out)
        self.assertFalse(any(c.startswith("ec2 describe-security-group-rules") for c in calls()))

    def test_status(self):
        out = self.run_script("status", FAKE_STACK="reused", FAKE_DOOR="open", FAKE_ROBOT="DISABLED")
        self.assertIn("OPEN to the world", out)
        self.assertRegex(out, r"sgr-0open\s+tcp\s+22\s+22\s+0\.0\.0\.0/0")
        self.assertRegex(out, r"sgr-0rdp6\s+tcp\s+3389\s+3389\s+::/0")
        self.assertNotIn("sgr-0office", out)
        self.assertNotIn("sgr-0egress", out)
        self.assertRegex(out, r"Fast robot: +DISABLED")
        self.assertRegex(out, r"Config verdict: +NON_COMPLIANT")
        self.assertRegex(out, r"SUCCEEDED\s+2026-12-17T09:04:20")
        out = self.run_script("status", FAKE_STACK="reused")
        self.assertIn("Door:                 closed", out)

    # --- cleanup -----------------------------------------------------------------------------------
    def test_cleanup_of_a_stack_that_created_the_recorder(self):
        out = self.run_script("cleanup", FAKE_STACK="own")
        log = calls()
        stop = next(i for i, c in enumerate(log) if c.startswith("configservice stop-configuration-recorder"))
        delete = next(i for i, c in enumerate(log) if c.startswith("cloudformation delete-stack"))
        empty = next(i for i, c in enumerate(log) if c.startswith("s3 rm s3://self-closing-door-evidencebucket-abc123"))
        remove = next(i for i, c in enumerate(log) if c.startswith("s3 rb s3://self-closing-door-evidencebucket-abc123"))
        self.assertLess(stop, delete)
        self.assertLess(delete, empty)
        self.assertLess(empty, remove)
        self.assertIn("--configuration-recorder-name default", log[stop])
        self.assertIn("are gone too", out)

    def test_cleanup_never_touches_a_recorder_it_did_not_create(self):
        out = self.run_script("cleanup", FAKE_STACK="reused")
        log = calls()
        self.assertFalse(any(c.startswith("configservice stop") for c in log))
        self.assertFalse(any(c.startswith("s3 ") for c in log))
        self.assertTrue(any(c.startswith("cloudformation wait stack-delete-complete") for c in log))
        self.assertIn("Your AWS Config recorder was not touched", out)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class BashScriptsTest(Scripts, unittest.TestCase):
    def run_in_shell(self, script, args, env):
        stub = Path(self.bin) / "aws"
        if not stub.exists():
            stub.write_text(f'#!/usr/bin/env bash\nexec "{Path(sys.executable).as_posix()}" "{FAKE.as_posix()}" "$@"\n',
                            encoding="utf-8", newline="\n")
            stub.chmod(0o755)
            which = subprocess.run([shutil.which("bash"), "-c", "command -v aws"], env=env, capture_output=True, text=True)
            self.assertEqual(which.stdout.strip().split("/")[-2:], [Path(self.bin).name, "aws"],
                             f"aws is not the fake one: {which.stdout}")
        return subprocess.run([shutil.which("bash"), (ROOT / "scripts" / f"{script}.sh").as_posix(), *args], env=env,
                              capture_output=True, text=True, encoding="utf-8", errors="replace")


@unittest.skipUnless(os.name == "nt" and shutil.which("powershell"), "needs Windows PowerShell")
class PowerShellScriptsTest(Scripts, unittest.TestCase):
    def run_in_shell(self, script, args, env):
        stub = Path(self.bin) / "aws.cmd"
        ps = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
        if not stub.exists():
            stub.write_text(f'@"{sys.executable}" "{FAKE}" %*\r\n', encoding="ascii")
            which = subprocess.run(ps + ["-Command", "(Get-Command aws).Source"], env=env, capture_output=True, text=True)
            self.assertEqual(Path(which.stdout.strip()).parent, Path(self.bin), f"aws is not the fake one: {which.stdout}")
        ps_args = [PS_NAMES.get(a, a) for a in args]
        return subprocess.run(ps + ["-File", str(ROOT / "scripts" / f"{script}.ps1"), *ps_args], env=env,
                              capture_output=True, text=True, encoding="utf-8", errors="replace")


class ScriptFilesTest(unittest.TestCase):
    def test_pairs_ascii_and_line_ends(self):
        scripts = sorted(p.name for p in (ROOT / "scripts").iterdir())
        self.assertEqual(scripts, sorted(f"{n}.{e}" for n in ["common", "deploy", "robot", "open-door", "status", "cleanup"]
                                         for e in ["sh", "ps1"]))
        for path in [ROOT / "template.yaml", *(ROOT / "scripts").iterdir()]:
            data = path.read_bytes()
            self.assertTrue(data.isascii(), f"{path.name} is not pure ASCII")
            if path.suffix == ".sh":
                self.assertNotIn(b"\r\n", data, f"{path.name} must keep LF line ends")

    def test_outputs_used_by_the_scripts_exist(self):
        from cfn import template
        outputs = set(template()["Outputs"])
        for path in (ROOT / "scripts").iterdir():
            text = path.read_text(encoding="utf-8")
            used = set(re.findall(r"\$\(output(?:_or_empty)? (\w+)\)", text)) | set(re.findall(r"\$(?:o|existing)\.(\w+)", text))
            self.assertTrue(used <= outputs, f"{path.name}: {used - outputs}")


if __name__ == "__main__":
    unittest.main()
