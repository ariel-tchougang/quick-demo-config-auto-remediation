"""Tests of the fast robot (the inline Lambda code of template.yaml) with fake EC2 and SNS clients.
No AWS call: the clients are replaced before each test.

    python -m unittest discover -s tests -v
"""
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cfn import fast_robot_code  # noqa: E402

os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-1")

DOOR = "sg-0door0000000000a"
OFFICE_SSH = {"SecurityGroupRuleId": "sgr-0office", "GroupId": DOOR, "IsEgress": False, "IpProtocol": "tcp",
              "FromPort": 22, "ToPort": 22, "CidrIpv4": "203.0.113.0/24"}
VPC_HTTPS = {"SecurityGroupRuleId": "sgr-0https", "GroupId": DOOR, "IsEgress": False, "IpProtocol": "tcp",
             "FromPort": 443, "ToPort": 443, "CidrIpv4": "10.44.0.0/16"}
EGRESS_ALL = {"SecurityGroupRuleId": "sgr-0egress", "GroupId": DOOR, "IsEgress": True, "IpProtocol": "-1",
              "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0"}


def world(rule_id, protocol="tcp", low=22, high=22, ipv6=False):
    rule = {"SecurityGroupRuleId": rule_id, "GroupId": DOOR, "IsEgress": False, "IpProtocol": protocol,
            "FromPort": low, "ToPort": high}
    rule["CidrIpv6" if ipv6 else "CidrIpv4"] = "::/0" if ipv6 else "0.0.0.0/0"
    return rule


class FakeEC2:
    """Answers like EC2: the rules of the group in two pages, and a revoke that removes them."""

    def __init__(self, rules, revoke_error=None):
        self.rules = list(rules)
        self.revoke_error = revoke_error
        self.revoked = []
        self.describes = 0

    def get_paginator(self, name):
        assert name == "describe_security_group_rules", name
        fake = self

        class Paginator:
            def paginate(self, Filters):
                assert Filters == [{"Name": "group-id", "Values": [DOOR]}], Filters
                fake.describes += 1
                rules = [r for r in fake.rules if r["GroupId"] == DOOR]
                half = len(rules) // 2
                return iter([{"SecurityGroupRules": rules[:half]}, {"SecurityGroupRules": rules[half:]}])

        return Paginator()

    def revoke_security_group_ingress(self, GroupId, SecurityGroupRuleIds):
        assert GroupId == DOOR
        if self.revoke_error:
            raise ClientError({"Error": {"Code": self.revoke_error, "Message": "x"}}, "RevokeSecurityGroupIngress")
        self.revoked.append(list(SecurityGroupRuleIds))
        self.rules = [r for r in self.rules if r["SecurityGroupRuleId"] not in SecurityGroupRuleIds]
        return {"Return": True}


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, TopicArn, Subject, Message):
        self.messages.append({"TopicArn": TopicArn, "Subject": Subject, "Message": Message})


def authorize_event(group_id=DOOR, seconds_ago=8, error=None):
    """An "AWS API Call via CloudTrail" event as EventBridge delivers it (fields the robot reads)."""
    when = (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    detail = {
        "eventVersion": "1.11",
        "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/Admin/trainer"},
        "eventTime": when, "eventSource": "ec2.amazonaws.com", "eventName": "AuthorizeSecurityGroupIngress",
        "awsRegion": "eu-west-1", "sourceIPAddress": "198.51.100.7",
        "requestParameters": {"groupId": group_id, "ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}},
        "responseElements": {"_return": True, "securityGroupRuleSet": {"items": [
            {"groupId": group_id, "securityGroupRuleId": "sgr-0open", "isEgress": False, "ipProtocol": "tcp",
             "fromPort": 22, "toPort": 22, "cidrIpv4": "0.0.0.0/0"}]}},
    }
    if error:
        detail["errorCode"] = error
    return {"version": "0", "detail-type": "AWS API Call via CloudTrail", "source": "aws.ec2", "detail": detail}


def modify_event():
    """ModifySecurityGroupRules puts the group ID in another place (shape to confirm in rehearsal)."""
    event = authorize_event()
    event["detail"]["eventName"] = "ModifySecurityGroupRules"
    event["detail"]["requestParameters"] = {"ModifySecurityGroupRulesRequest": {
        "GroupId": DOOR, "SecurityGroupRule": {"SecurityGroupRuleId": "sgr-0office", "SecurityGroupRule": {
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"}}}}
    return event


def load_robot():
    module = types.ModuleType("index")
    exec(compile(fast_robot_code(), "index.py", "exec"), module.__dict__)  # noqa: S102 - our own template code
    return module


class FastRobotTest(unittest.TestCase):
    def setUp(self):
        os.environ.update(SECURITY_GROUP_ID=DOOR, WATCHED_PORTS="22,3389",
                          TOPIC_ARN="arn:aws:sns:eu-west-1:111122223333:self-closing-door-robots")
        self.robot = load_robot()
        self.sns = FakeSNS()
        self.robot.sns = self.sns

    def use(self, *rules, revoke_error=None):
        self.ec2 = FakeEC2(rules, revoke_error)
        self.robot.ec2 = self.ec2

    def test_closes_ssh_open_to_the_world_and_keeps_the_legitimate_rules(self):
        self.use(OFFICE_SSH, VPC_HTTPS, EGRESS_ALL, world("sgr-0open"))
        result = self.robot.handler(authorize_event(), None)
        self.assertEqual(result["action"], "closed")
        self.assertEqual(self.ec2.revoked, [["sgr-0open"]])
        self.assertEqual({r["SecurityGroupRuleId"] for r in self.ec2.rules}, {"sgr-0office", "sgr-0https", "sgr-0egress"})
        self.assertEqual(result["rules"], ["sgr-0open tcp 22 from 0.0.0.0/0"])
        self.assertEqual(result["openedBy"], "arn:aws:sts::111122223333:assumed-role/Admin/trainer")
        self.assertIn(result["secondsOpen"], range(8, 15))

    def test_reports_on_the_topic_with_the_time_the_door_stayed_open(self):
        self.use(world("sgr-0open"))
        self.robot.handler(authorize_event(seconds_ago=12), None)
        self.assertEqual(len(self.sns.messages), 1)
        message = self.sns.messages[0]
        self.assertRegex(message["Subject"], r"^\[fast robot\] Door closed on sg-0door0000000000a, 1\d s after it was opened$")
        self.assertLessEqual(len(message["Subject"]), 100)
        self.assertTrue(message["Subject"].isascii())
        for part in ["The fast robot closed the door.", "sgr-0open tcp 22 from 0.0.0.0/0", "198.51.100.7",
                     "assumed-role/Admin/trainer", "AuthorizeSecurityGroupIngress"]:
            self.assertIn(part, message["Message"])

    def test_closes_rdp_on_ipv6_all_traffic_and_wide_port_ranges(self):
        self.use(OFFICE_SSH, world("sgr-0rdp6", low=3389, high=3389, ipv6=True), world("sgr-0all", "-1", -1, -1),
                 world("sgr-0range", "tcp", 0, 65535), world("sgr-0udp", "udp", 3389, 3389))
        result = self.robot.handler(authorize_event(), None)
        self.assertEqual(sorted(self.ec2.revoked[0]), ["sgr-0all", "sgr-0range", "sgr-0rdp6", "sgr-0udp"])
        self.assertIn("sgr-0rdp6 tcp 3389 from ::/0", result["rules"])
        self.assertIn("sgr-0range tcp 0-65535 from 0.0.0.0/0", result["rules"])
        self.assertIn("sgr-0all all traffic from 0.0.0.0/0", result["rules"])

    def test_leaves_other_ports_and_icmp_open_to_the_world(self):
        self.use(world("sgr-0web", "tcp", 80, 80), world("sgr-0ping", "icmp", -1, -1))
        result = self.robot.handler(authorize_event(), None)
        self.assertEqual(result["action"], "nothing to close")
        self.assertEqual(self.ec2.revoked, [])
        self.assertEqual(self.sns.messages, [])

    def test_ignores_every_other_security_group(self):
        self.use(world("sgr-0open"))
        result = self.robot.handler(authorize_event(group_id="sg-0someoneelse"), None)
        self.assertEqual(result["action"], "ignored")
        self.assertEqual(self.ec2.describes, 0)
        self.assertEqual(self.ec2.revoked, [])

    def test_ignores_a_call_that_failed(self):
        self.use(world("sgr-0open"))
        result = self.robot.handler(authorize_event(error="Client.InvalidPermission.Duplicate"), None)
        self.assertEqual(result["action"], "ignored")
        self.assertEqual(self.ec2.describes, 0)

    def test_modify_security_group_rules_is_handled_too(self):
        self.use(world("sgr-0office"))
        result = self.robot.handler(modify_event(), None)
        self.assertEqual(result["action"], "closed")
        self.assertEqual(result["groupId"], DOOR)

    def test_door_already_closed_by_the_other_robot(self):
        for code in ["InvalidPermission.NotFound", "InvalidSecurityGroupRuleId.NotFound"]:
            self.use(world("sgr-0open"), revoke_error=code)
            result = self.robot.handler(authorize_event(), None)
            self.assertEqual(result["action"], "already closed", code)
        self.assertEqual(self.sns.messages, [])

    def test_other_errors_are_raised_so_that_they_show_in_the_logs(self):
        self.use(world("sgr-0open"), revoke_error="UnauthorizedOperation")
        with self.assertRaises(ClientError):
            self.robot.handler(authorize_event(), None)

    def test_without_topic_it_only_logs(self):
        del os.environ["TOPIC_ARN"]
        self.use(world("sgr-0open"))
        self.assertEqual(self.robot.handler(authorize_event(), None)["action"], "closed")
        self.assertEqual(self.sns.messages, [])

    def test_unreadable_event_time(self):
        self.use(world("sgr-0open"))
        event = authorize_event()
        event["detail"]["eventTime"] = "yesterday"
        result = self.robot.handler(event, None)
        self.assertIsNone(result["secondsOpen"])
        self.assertTrue(self.sns.messages[0]["Subject"].endswith(", now"))

    def test_watched_ports_come_from_the_environment(self):
        os.environ["WATCHED_PORTS"] = "22"
        self.use(world("sgr-0rdp", low=3389, high=3389))
        self.assertEqual(self.robot.handler(authorize_event(), None)["action"], "nothing to close")

    def test_the_code_is_ascii(self):
        self.assertTrue(fast_robot_code().isascii())


if __name__ == "__main__":
    unittest.main()
