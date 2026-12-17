"""Safety rules of template.yaml: both robots act on the demo security group only, the AWS Config
names are the documented ones, the recorder records only what the demo needs.

    python -m unittest discover -s tests -v
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cfn import ROOT, resources, template  # noqa: E402

DOOR_ARN = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:security-group/${DoorSecurityGroup.GroupId}"


def statements(role):
    return [s for p in role["Properties"].get("Policies", []) for s in p["PolicyDocument"]["Statement"]]


class TemplateTest(unittest.TestCase):
    def setUp(self):
        self.r = resources()

    def test_the_door_starts_compliant(self):
        ingress = self.r["DoorSecurityGroup"]["Properties"]["SecurityGroupIngress"]
        self.assertEqual({rule["CidrIp"] for rule in ingress}, {"203.0.113.0/24", "10.44.0.0/16"})
        self.assertNotIn("0.0.0.0/0", str(ingress))

    def test_config_rule_is_the_managed_restricted_ssh_scoped_to_the_door(self):
        props = self.r["RestrictedSshRule"]["Properties"]
        self.assertEqual(props["Source"], {"Owner": "AWS", "SourceIdentifier": "INCOMING_SSH_DISABLED"})
        self.assertEqual(props["Scope"]["ComplianceResourceTypes"], ["AWS::EC2::SecurityGroup"])
        self.assertEqual(props["Scope"]["ComplianceResourceId"], {"Fn::GetAtt": ["DoorSecurityGroup", "GroupId"]})

    def test_automatic_remediation(self):
        props = self.r["RestrictedSshRemediation"]["Properties"]
        self.assertEqual(props["TargetId"], "AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules")
        self.assertEqual(props["TargetType"], "SSM_DOCUMENT")
        self.assertIs(props["Automatic"], True)
        self.assertTrue(1 <= props["MaximumAutomaticAttempts"] <= 25)
        self.assertEqual(props["Parameters"]["SecurityGroupId"], {"ResourceValue": {"Value": "RESOURCE_ID"}})
        self.assertEqual(props["Parameters"]["AutomationAssumeRole"]["StaticValue"]["Values"],
                         [{"Fn::GetAtt": ["RemediationRole", "Arn"]}])
        trust = self.r["RemediationRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
        self.assertEqual(trust["Principal"], {"Service": "ssm.amazonaws.com"})

    def test_both_robots_may_revoke_on_the_door_only(self):
        for role in ["FastRobotRole", "RemediationRole"]:
            revoke = [s for s in statements(self.r[role]) if "ec2:RevokeSecurityGroupIngress" in str(s["Action"])]
            self.assertEqual(len(revoke), 1, role)
            resources_ = [x["Fn::Sub"] for x in revoke[0]["Resource"]]
            self.assertIn(DOOR_ARN, resources_, role)
            self.assertTrue(all(":security-group-rule/" in x or x == DOOR_ARN for x in resources_), role)
            for s in statements(self.r[role]):
                if s.get("Resource") == "*":
                    self.assertTrue(all(a.startswith(("ec2:Describe", "ssm:")) for a in
                                        ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])), (role, s))

    def test_fast_robot_wiring(self):
        pattern = self.r["FastRobotRule"]["Properties"]["EventPattern"]
        self.assertEqual(pattern["detail-type"], ["AWS API Call via CloudTrail"])
        self.assertEqual(pattern["detail"]["eventName"], ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"])
        self.assertEqual(self.r["FastRobotRule"]["Properties"]["State"], {"Ref": "FastRobotState"})
        env = self.r["FastRobotFunction"]["Properties"]["Environment"]["Variables"]
        self.assertEqual(env["SECURITY_GROUP_ID"], {"Fn::GetAtt": ["DoorSecurityGroup", "GroupId"]})

    def test_the_recorder_records_only_what_the_demo_needs_continuously(self):
        recorder = self.r["ConfigRecorder"]
        self.assertEqual(recorder["Condition"], "MakeRecorder")
        group = recorder["Properties"]["RecordingGroup"]
        self.assertIs(group["AllSupported"], False)
        self.assertEqual(group["RecordingStrategy"], {"UseOnly": "INCLUSION_BY_RESOURCE_TYPES"})
        self.assertEqual(group["ResourceTypes"], ["AWS::EC2::SecurityGroup", "AWS::Config::ResourceCompliance"])
        self.assertEqual(recorder["Properties"]["RecordingMode"], {"RecordingFrequency": "CONTINUOUS"})
        self.assertEqual(self.r["ConfigDeliveryChannel"]["Condition"], "MakeRecorder")
        self.assertEqual(self.r["ManagementTrail"]["Condition"], "MakeTrail")
        self.assertEqual(self.r["EvidenceBucket"]["DeletionPolicy"], "Retain")

    def test_compliance_news_uses_documented_fields(self):
        target = self.r["ComplianceNewsRule"]["Properties"]["Targets"][0]["InputTransformer"]
        self.assertEqual(target["InputPathsMap"]["verdict"], "$.detail.newEvaluationResult.complianceType")
        self.assertEqual(target["InputPathsMap"]["resource"], "$.detail.resourceId")

    def test_every_resource_is_found_by_the_resource_group(self):
        query = self.r["DemoResourceGroup"]["Properties"]["ResourceQuery"]["Query"]
        self.assertEqual(query["TagFilters"][0]["Values"], ["quick-demo-config-auto-remediation"])
        for script in ["deploy.sh", "common.sh", "common.ps1"]:
            text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
            if "DEMO_TAG=" in text or "$DemoTag =" in text:
                self.assertIn("Application=quick-demo-config-auto-remediation", text)


class ReadmeTest(unittest.TestCase):
    def test_same_sections_in_both_languages(self):
        en = re.findall(r"^(#{2,3}) ", (ROOT / "README.md").read_text(encoding="utf-8"), re.M)
        fr = re.findall(r"^(#{2,3}) ", (ROOT / "README.fr.md").read_text(encoding="utf-8"), re.M)
        self.assertEqual(en, fr)

    def test_same_commands_and_names_in_both_languages(self):
        def code(name):
            text = (ROOT / name).read_text(encoding="utf-8")
            # bash and PowerShell blocks only (the diagram is translated), comments removed
            return [re.sub(r"\s+#.*", "", line).strip() for block in re.findall(r"```(?:bash|powershell)\n(.*?)```", text, re.S)
                    for line in block.splitlines()]
        self.assertEqual(code("README.md"), code("README.fr.md"))

    def test_names_in_the_readmes_exist(self):
        t = (ROOT / "template.yaml").read_text(encoding="utf-8")
        for readme in ["README.md", "README.fr.md"]:
            text = (ROOT / readme).read_text(encoding="utf-8")
            for name in ["INCOMING_SSH_DISABLED", "AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules",
                         "203.0.113.0/24", "AWS::Config::ResourceCompliance"]:
                self.assertIn(name, text, readme)
                self.assertIn(name, t)
            self.assertNotRegex(text, r"\b(?!111122223333)\d{12}\b", f"{readme}: an account ID?")

    def test_no_real_account_id_anywhere(self):
        for path in ROOT.rglob("*"):
            if path.is_file() and path.suffix in {".md", ".sh", ".ps1", ".py", ".yaml"} and "__pycache__" not in path.parts:
                found = set(re.findall(r"(?<![\w-])\d{12}(?![\w-])", path.read_text(encoding="utf-8")))
                self.assertTrue(found <= {"111122223333", "444455556666"}, f"{path.name}: {found}")


if __name__ == "__main__":
    unittest.main()
