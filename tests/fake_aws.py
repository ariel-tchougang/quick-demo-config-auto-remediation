"""A fake AWS CLI for the tests: answers the calls the scripts make, with canned data. It never calls AWS.

It applies the real --query JMESPath expressions (jmespath comes with boto3/botocore) and imitates the
CLI's text and JSON output, so the tests check the expressions the scripts send. The account is chosen
with environment variables:

  FAKE_STACK     none | own | reused   the stack before the deploy (own = it created recorder and trail)
  FAKE_RECORDER  none | all | include | include-no-sg | include-no-compliance | exclude-sg | daily | stopped
  FAKE_CHANNEL   none | orphan         a delivery channel without a recorder
  FAKE_TRAILS    none | multi | home-stopped | org-unknown
  FAKE_ROBOT     ENABLED | DISABLED    state of the fast robot's EventBridge rule
  FAKE_OPEN_POLLS  how many describe-security-group-rules calls still see the opened rule (open-door)
  FAKE_DOOR      closed | open         for status
"""
import json
import os
import sys
from pathlib import Path

import jmespath

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "tests" / "fake_aws_calls.log"
SG = "sg-0door0000000000a"
ENV = os.environ.get


def calls():
    return LOG.read_text(encoding="utf-8").splitlines() if LOG.exists() else []


def arg(args, name):
    return args[args.index(name) + 1] if name in args else None


def text(value):
    """The CLI text output: one line per list item, the items of an inner list separated by tabs."""
    if value is None:
        return "None"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, list):
        if value and all(not isinstance(v, (list, dict)) for v in value):
            return "\t".join(text(v) for v in value)
        return "\n".join(text(v) for v in value)
    return str(value)


def fail(message, code=254):
    sys.stderr.write(f"\nAn error occurred {message}\n")
    return code


def stack_outputs():
    deployed = any(c.startswith("cloudformation deploy") for c in calls())
    before = ENV("FAKE_STACK", "none")
    if before == "none" and not deployed:
        return None
    own = before == "own" or (deployed and "CreateRecorder=true" in " ".join(c for c in calls() if c.startswith("cloudformation deploy")))
    trail = before == "own" or (deployed and "CreateTrail=true" in " ".join(c for c in calls() if c.startswith("cloudformation deploy")))
    outputs = {
        "SecurityGroupId": SG, "SecurityGroupName": "self-closing-door-backoffice", "VpcId": "vpc-0demo",
        "FastRobotRuleName": "self-closing-door-fast-robot", "FastRobotFunctionName": "self-closing-door-fast-robot",
        "FastRobotLogGroup": "/aws/lambda/self-closing-door-fast-robot",
        "ConfigRuleName": "self-closing-door-restricted-ssh",
        "RemediationDocument": "AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules",
        "RemediationRoleArn": "arn:aws:iam::111122223333:role/self-closing-door-RemediationRole-ABC",
        "TopicArn": "arn:aws:sns:eu-west-1:111122223333:self-closing-door-robots",
        "RecorderCreatedByStack": "true" if own else "false",
        "TrailCreatedByStack": "true" if trail else "false",
    }
    if own or trail:
        outputs["EvidenceBucketName"] = "self-closing-door-evidencebucket-abc123"
    return {"Stacks": [{"Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}


def recorders():
    kind = ENV("FAKE_RECORDER", "none")
    if kind == "none":
        return {"ConfigurationRecorders": []}
    group = {"allSupported": True, "includeGlobalResourceTypes": False,
             "recordingStrategy": {"useOnly": "ALL_SUPPORTED_RESOURCE_TYPES"}, "resourceTypes": [],
             "exclusionByResourceTypes": {"resourceTypes": []}}
    mode = {"recordingFrequency": "CONTINUOUS", "recordingModeOverrides": []}
    if kind.startswith("include"):
        types = ["AWS::EC2::SecurityGroup", "AWS::Config::ResourceCompliance", "AWS::S3::Bucket"]
        if kind == "include-no-sg":
            types.remove("AWS::EC2::SecurityGroup")
        if kind == "include-no-compliance":
            types.remove("AWS::Config::ResourceCompliance")
        group.update(allSupported=False, recordingStrategy={"useOnly": "INCLUSION_BY_RESOURCE_TYPES"}, resourceTypes=types)
    if kind == "exclude-sg":
        group.update(allSupported=False, recordingStrategy={"useOnly": "EXCLUSION_BY_RESOURCE_TYPES"},
                     exclusionByResourceTypes={"resourceTypes": ["AWS::EC2::SecurityGroup"]})
    if kind == "daily":
        mode["recordingModeOverrides"] = [{"description": "cheaper", "recordingFrequency": "DAILY",
                                           "resourceTypes": ["AWS::EC2::SecurityGroup", "AWS::EC2::Instance"]}]
    return {"ConfigurationRecorders": [{"arn": "arn:aws:config:eu-west-1:111122223333:configuration-recorder/default/x",
                                        "name": "default", "roleARN": "arn:aws:iam::111122223333:role/config",
                                        "recordingGroup": group, "recordingMode": mode, "recordingScope": "PAID"}]}


TRAILS = {
    "none": [],
    "multi": [{"Name": "org-audit", "TrailARN": "arn:aws:cloudtrail:us-east-1:111122223333:trail/org-audit",
               "IsMultiRegionTrail": True, "HomeRegion": "us-east-1", "IsOrganizationTrail": False}],
    "home-stopped": [{"Name": "old", "TrailARN": "arn:aws:cloudtrail:eu-west-1:111122223333:trail/old",
                      "IsMultiRegionTrail": False, "HomeRegion": "eu-west-1"},
                     {"Name": "elsewhere", "TrailARN": "arn:aws:cloudtrail:us-west-2:111122223333:trail/elsewhere",
                      "IsMultiRegionTrail": False, "HomeRegion": "us-west-2"}],
    "org-unknown": [{"Name": "aws-controltower-BaselineCloudTrail",
                     "TrailARN": "arn:aws:cloudtrail:eu-west-1:444455556666:trail/aws-controltower-BaselineCloudTrail",
                     "IsMultiRegionTrail": True, "HomeRegion": "eu-west-1", "IsOrganizationTrail": True}],
}


def main(args):
    with open(LOG, "a", encoding="utf-8") as log:
        log.write(" ".join(args) + "\n")
    service, command = args[0], args[1]
    key = (service, command)
    if key == ("cloudformation", "describe-stacks"):
        data = stack_outputs()
        if data is None:
            return fail("(ValidationError) when calling the DescribeStacks operation: Stack with id self-closing-door does not exist", 254)
    elif key in [("cloudformation", "deploy"), ("cloudformation", "delete-stack"), ("cloudformation", "wait"),
                 ("s3", "rm"), ("s3", "rb")]:
        return 0  # the real CLI prints progress only; the test reads the calls log
    elif key == ("configservice", "describe-configuration-recorders"):
        data = recorders()
    elif key == ("configservice", "describe-delivery-channels"):
        orphan = ENV("FAKE_CHANNEL", "none") == "orphan" or ENV("FAKE_RECORDER", "none") != "none"
        data = {"DeliveryChannels": [{"name": "default", "s3BucketName": "old-config-bucket"}] if orphan else []}
    elif key == ("configservice", "describe-configuration-recorder-status"):
        recording = ENV("FAKE_RECORDER", "none") != "stopped"
        data = {"ConfigurationRecordersStatus": [{"name": "default", "recording": recording, "lastStatus": "SUCCESS"}]}
    elif key == ("configservice", "stop-configuration-recorder"):
        return 0
    elif key == ("configservice", "describe-compliance-by-config-rule"):
        data = {"ComplianceByConfigRules": [{"ConfigRuleName": arg(args, "--config-rule-names"),
                                             "Compliance": {"ComplianceType": "NON_COMPLIANT"}}]}
    elif key == ("configservice", "describe-config-rule-evaluation-status"):
        data = {"ConfigRulesEvaluationStatus": [{"LastSuccessfulEvaluationTime": "2026-12-17T09:04:12+00:00"}]}
    elif key == ("configservice", "describe-remediation-execution-status"):
        data = {"RemediationExecutionStatuses": [{"State": "SUCCEEDED", "InvocationTime": "2026-12-17T09:04:20+00:00",
                                                  "LastUpdatedTime": "2026-12-17T09:04:41+00:00"}]}
    elif key == ("cloudtrail", "describe-trails"):
        data = {"trailList": TRAILS[ENV("FAKE_TRAILS", "none")]}
    elif key == ("cloudtrail", "get-trail-status"):
        name = arg(args, "--name")
        if "444455556666" in name:
            return fail("(TrailNotFoundException) when calling the GetTrailStatus operation: Unknown trail", 254)
        data = {"IsLogging": "trail/org-audit" in name}
    elif key == ("events", "describe-rule"):
        state = ENV("FAKE_ROBOT", "ENABLED")
        for c in calls():  # the last switch wins
            if c.startswith("events enable-rule"):
                state = "ENABLED"
            elif c.startswith("events disable-rule"):
                state = "DISABLED"
        data = {"Name": arg(args, "--name"), "State": state}
    elif key in [("events", "enable-rule"), ("events", "disable-rule")]:
        return 0
    elif key == ("ec2", "authorize-security-group-ingress"):
        assert arg(args, "--group-id") == SG and arg(args, "--cidr") == "0.0.0.0/0", args
        data = {"Return": True, "SecurityGroupRules": [{"SecurityGroupRuleId": "sgr-0open", "GroupId": SG,
                                                        "IsEgress": False, "IpProtocol": "tcp",
                                                        "FromPort": int(arg(args, "--port")),
                                                        "ToPort": int(arg(args, "--port")), "CidrIpv4": "0.0.0.0/0"}]}
    elif key == ("ec2", "describe-security-group-rules"):
        rules = [{"SecurityGroupRuleId": "sgr-0office", "GroupId": SG, "IsEgress": False, "IpProtocol": "tcp",
                  "FromPort": 22, "ToPort": 22, "CidrIpv4": "203.0.113.0/24"},
                 {"SecurityGroupRuleId": "sgr-0egress", "GroupId": SG, "IsEgress": True, "IpProtocol": "-1",
                  "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0"}]
        polls = sum(c.startswith("ec2 describe-security-group-rules") for c in calls())
        still_open = polls <= int(ENV("FAKE_OPEN_POLLS", "0"))
        if ENV("FAKE_DOOR", "closed") == "open" or still_open:
            rules.append({"SecurityGroupRuleId": "sgr-0open", "GroupId": SG, "IsEgress": False, "IpProtocol": "tcp",
                          "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"})
            rules.append({"SecurityGroupRuleId": "sgr-0rdp6", "GroupId": SG, "IsEgress": False, "IpProtocol": "tcp",
                          "FromPort": 3389, "ToPort": 3389, "CidrIpv6": "::/0"})
        data = {"SecurityGroupRules": rules}
    else:
        sys.stderr.write(f"fake aws: unexpected call {args}\n")
        return 2
    expression = arg(args, "--query")
    if expression:
        data = jmespath.search(expression, data)
    print(text(data) if arg(args, "--output") == "text" else json.dumps(data))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
