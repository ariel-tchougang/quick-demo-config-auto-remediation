# 🚪 The self-closing door: AWS Config and automatic remediation

[Version française](README.fr.md)

- **Duration:** 5 minutes (short version, act 2 prepared before class) or 7 to 8 minutes (everything
  live), plus an optional 3-minute expert bonus.
- **The point:** *detecting fast is a robot's job; proving compliance over time is AWS Config's job.*
  A security group opened to the world closes by itself, twice: within seconds (EventBridge + Lambda),
  then within minutes (an AWS Config managed rule with an automatic SSM remediation). The Config
  resource timeline keeps the proof: who opened the door, when, and who closed it.
- **Format:** 50/50. A script deploys everything before class (and checks the account first). Live,
  you only use the consoles: EC2 (open the door), EventBridge (switch the fast robot off), AWS Config
  (verdict, remediation, timeline).
- **Courses:** AWS Security Essentials (module 2, slides 21-22, AWS Config; right after Lab 2, where
  overly open security groups are fixed by hand), and any course that shows AWS Config, compliance
  or automated remediation (Cloud Practitioner, Technical Essentials, CloudOps, Security Engineering).
- **Audience:** beginners (the story and three consoles, no code on screen). The expert bonus shows
  the CloudTrail event, the runbook and the configuration item for a technical audience.
- **Cost:** a few cents. Nothing runs by the hour: no instance, a security group alone is free.

## The story

Example Corp, Monday 2 a.m. A back-office server misbehaves. An engineer, in a hurry, opens SSH
(port 22) **to the whole internet** "just for five minutes". In Lab 2 you closed such doors by hand.
Here, nobody needs to:

1. **Act 1, the fast robot.** You add the rule `SSH, 0.0.0.0/0` in the EC2 console. A few seconds
   later the rule is gone, and an e-mail says "*[fast robot] Door closed on sg-..., 9 s after it was
   opened*", with who opened it and from where.
2. **Act 2, the compliance robot.** "And if the robot is down, or was never deployed?" You switch
   the fast robot off and open the door again. AWS Config marks the security group
   **NON_COMPLIANT** (managed rule `restricted-ssh`), then its **automatic remediation** (an SSM
   Automation runbook) removes the rule. The group is **COMPLIANT** again, without a human.
3. **Act 3, the proof.** The Config **resource timeline** shows the configuration changes, the
   CloudTrail events (who opened, who closed) and the compliance changes, in order.

> 💬 *"Detecting fast is a robot's job. Proving to an auditor, six months later, that the door was
> closed, and when, is AWS Config's job."*

## Architecture

```
You, in the EC2 console ── AuthorizeSecurityGroupIngress ──> security group "self-closing-door-backoffice"
                                    │                                   (SSH from 203.0.113.0/24 only)
          ┌─────────────────────────┴───────────────────────────┐
          │ Robot 1: fast (seconds)                             │ Robot 2: compliance (minutes)
          ▼                                                     ▼
 CloudTrail ──> EventBridge rule ──> Lambda              AWS Config recorder (configuration item)
 (a trail must log)  "fast-robot"     "fast-robot"            │
                     ENABLED/DISABLED   │ revokes 22/3389      ▼
                                        │ open to the world   Config rule restricted-ssh
                                        ▼                     (INCOMING_SSH_DISABLED, this group only)
                                   SNS "robots" <──────────── │ NON_COMPLIANT -> automatic remediation
                                   (e-mail, optional)         ▼
                                        ▲              SSM Automation runbook
                                        └── EventBridge   AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules
                                           (compliance    (revokes every inbound rule from 0.0.0.0/0 or ::/0)
                                            change)
```

- **The door:** a security group in a VPC of its own (both free), with two legitimate rules: SSH
  from `203.0.113.0/24` (a documentation range standing for the office VPN) and HTTPS from the VPC.
  It starts **COMPLIANT**.
- **Both robots act on this security group only.** The Config rule is scoped to its ID, the Lambda
  ignores every other group, and both IAM roles may revoke rules of that group only. Your other
  security groups are never touched.
- **The fast robot** watches ports 22 and 3389 (SSH, RDP), IPv4 and IPv6, TCP, UDP and "all traffic".
  It reads the rules of the group rather than the event, so it also catches an existing rule
  changed to `0.0.0.0/0` (`ModifySecurityGroupRules`).
- **The compliance robot** is the managed rule `restricted-ssh` (identifier `INCOMING_SSH_DISABLED`,
  triggered by configuration changes and periodically) with an automatic remediation: 3 attempts in
  60 seconds at most.

### Why switch the fast robot off for act 2?

If the fast robot closes the door in a few seconds, AWS Config may never record the open state: its
configuration item can already show the closed door, and the rule stays COMPLIANT. AWS does not
document how a change that lasts a few seconds is recorded: check it in rehearsal (see the
checklist). So act 2 runs with the fast robot **off** (one click on its EventBridge rule), and both
robots show clearly. Either way, the CloudTrail events of act 1 are in the timeline.

> 💬 *"The fast robot can be faster than the auditor. What remains is the CloudTrail trace, and
> Config links it to the resource."*

## Files

| File | Role |
|---|---|
| `template.yaml` | CloudFormation: VPC + security group, the fast robot (EventBridge rule, Lambda with its code inline, role, log group), the compliance robot (Config rule, remediation, its role), SNS topic, resource group. Optionally: the Config recorder + delivery channel + bucket, a CloudTrail trail |
| `scripts/deploy.sh`, `.ps1` | Checks the account (Config recorder, CloudTrail trail), deploys the stack `self-closing-door`, prints the console links |
| `scripts/open-door.sh`, `.ps1` | Opens port 22 (or 3389) to the world with your identity and times how long it stays open: for the rehearsal, and as a fallback for the console step |
| `scripts/robot.sh`, `.ps1` | `on`, `off`, `status`: switches the fast robot (its EventBridge rule) |
| `scripts/status.sh`, `.ps1` | Both robots at a glance: open rules, robot state, Config verdict, remediations, recorder |
| `scripts/cleanup.sh`, `.ps1` | Stops the recorder if the stack created it, deletes the stack, empties and deletes the evidence bucket |
| `tests/` | The Lambda with fake EC2 and SNS clients, every script in bash and PowerShell against a fake AWS CLI, the template's safety rules |

## Before class

### 1. Check the account (the deploy script does it, here is what it looks at)

**AWS Config allows one customer managed configuration recorder per account and per Region.** Your
account may already have one (AWS Control Tower, Security Hub, a previous setup). Look:

```bash
aws configservice describe-configuration-recorders --region eu-west-1
aws configservice describe-configuration-recorder-status --region eu-west-1
aws cloudtrail describe-trails --region eu-west-1 --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail]'
```

| What the account has | What `deploy` does |
|---|---|
| No recorder | Creates one that records **only** `AWS::EC2::SecurityGroup` and `AWS::Config::ResourceCompliance` (the compliance history of the timeline), continuously, + a delivery channel + an S3 bucket. Deleted with the stack |
| A recorder that records security groups | Reuses it, **never changes it**. Warns if it records them daily (act 2 needs continuous recording), if it does not record `AWS::Config::ResourceCompliance` (no compliance events in the timeline), or if it is stopped |
| A recorder that does not record security groups | Stops with a message: add the type yourself (AWS Config > Settings) or use another Region |
| A delivery channel without a recorder | Stops with a message (rare: a half-removed setup) |

Service-linked recorders (Security Hub, CloudWatch...) are not returned by
`describe-configuration-recorders` without a name, and do not count.

**EventBridge receives the CloudTrail events only if a trail logs in the Region.** If no trail covers
the Region (multi-Region, or created in this Region) and logs, the stack creates a single-Region trail
of management events. An organization trail seen from a member account cannot always be read: the
script reuses it with a warning. Check in rehearsal that the fast robot reacts, otherwise redeploy
with `--trail create`.

To force a choice: `--recorder create|reuse`, `--trail create|reuse` (PowerShell: `-Recorder`, `-Trail`).

### 2. Deploy (the day before, or at least 30 minutes before the demo)

From AWS CloudShell or your computer (AWS CLI v2):

```bash
bash scripts/deploy.sh                                       # eu-west-1, default profile
bash scripts/deploy.sh --region eu-west-3 --profile training --email trainer@example.com
```

```powershell
.\scripts\deploy.ps1
.\scripts\deploy.ps1 -Region eu-west-3 -AwsProfile training -Email trainer@example.com
```

- **The e-mail is optional.** With it, confirm the subscription (a message from AWS Notifications)
  before class. Without it, the fast robot's message is in its CloudWatch log group.
- Wait until the Config rule shows the security group as **Compliant** (first evaluation).

### 3. Rehearse once (it also fills the timeline for act 3)

```bash
bash scripts/open-door.sh          # fast robot on: "Door CLOSED after N s"
bash scripts/robot.sh off
bash scripts/open-door.sh          # fast robot off: AWS Config closes it, a few minutes
bash scripts/robot.sh on
bash scripts/status.sh
```

Write the numbers in the checklist below.

### 4. Short version only (5 minutes): prepare act 2

About **20 minutes before the demo**: `bash scripts/robot.sh off`, then open the door in the console
(or `bash scripts/open-door.sh --watch-minutes 0`), then `bash scripts/robot.sh on`. The fast robot
only reacts to new API calls: the door you opened stays for AWS Config, which closes it on its own.
In class, act 2 shows the result instead of waiting for it.

### 5. Just before the demo, open these tabs

1. **EC2 > Security groups >** `self-closing-door-backoffice` **> Inbound rules** (link printed by the
   deploy script).
2. **Amazon EventBridge > Rules >** `self-closing-door-fast-robot`.
3. **Your mailbox** (or the log group `/aws/lambda/self-closing-door-fast-robot`, Live tail).
4. **AWS Config > Rules >** `self-closing-door-restricted-ssh`.
5. **AWS Config > Resources >** the security group **> Resource timeline**.

Check: the fast robot is **Enabled**, the door is closed (`bash scripts/status.sh`).

## The demo, minute by minute

**The effect we're after:** the door is opened **on purpose**, the way it happens for real (a hurried
engineer, the console, the whole internet). The class watches it close without a human, twice, and
then sees that the account remembers everything.

### Full version (7 to 8 minutes)

| Min | Step | What the class sees |
|---|---|---|
| 0:00 | **The scene.** Tab 1: the security group, SSH from the office only. Remind Lab 2: you closed such doors by hand | A clean, compliant door |
| 0:30 | **Act 1: open the door.** Edit inbound rules > Add rule > Type **SSH**, Source **Anywhere-IPv4** > Save rules | `22 / 0.0.0.0/0` in the list |
| 0:45 | **Refresh** every 5 seconds (the refresh button of the list) | The rule disappears, in a few seconds |
| 1:15 | Tab 3: the e-mail "**[fast robot] Door closed...**": who, from where, how many seconds | Your own identity and IP address |
| 2:00 | **Act 2: "and if the robot is down?"** Tab 2: **Disable** the rule. Tab 1: open the door again, same way | The door stays open |
| 2:30 | Tab 4: the Config rule. Show: managed rule `restricted-ssh`, trigger "configuration changes", scope (this group only), **Remediation action: automatic**, runbook `AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules` | While Config works |
| 3:30 | Refresh tab 4 | **Noncompliant**, then the remediation status: action executed |
| 5:00 | Tab 1: refresh | The open rule is gone; office SSH and HTTPS are still there. Tab 4: **Compliant** |
| 5:30 | **Act 3: the proof.** Tab 5, Resource timeline: configuration changes, **CloudTrail events** (`AuthorizeSecurityGroupIngress` by you, `RevokeSecurityGroupIngress` by the robots' roles), compliance changes | Who, when, and the fix |
| 7:00 | **The end.** Tab 2: **Enable** the fast robot again | |

The times of act 2 depend on AWS Config (not documented, measure them in rehearsal). While you wait,
explain the recorder, the rule and the remediation (the diagram above, or slides 21-22).

### Short version (5 minutes, act 2 prepared)

| Min | Step |
|---|---|
| 0:00 | The scene (as above) |
| 0:30 | Act 1 live (as above), until the e-mail |
| 2:00 | Act 2 shown: "20 minutes ago, with the robot off, I opened the door." Tab 4: the rule, its automatic remediation, its **Remediation status** (succeeded) |
| 3:00 | Act 3: the timeline (the door opened 20 minutes ago, Noncompliant, the remediation, Compliant; and act 1's CloudTrail events) |
| 4:30 | The end |

> 💬 *0:00: "In Lab 2, you closed these doors by hand. Who closes them at 2 a.m.?"*
>
> 💬 *0:45: "Nobody touched anything. The robot read the CloudTrail event and closed the door."*
>
> 💬 *1:15: "It even knows who opened it, and from where."*
>
> 💬 *2:00: "Robots fail, or nobody deployed them. What then?"*
>
> 💬 *3:30: "AWS Config does not prevent: it records, evaluates, and here it repairs. Slower, but it
> keeps everything."*
>
> 💬 *5:30: "An auditor asks: was SSH ever open to the internet in the last six months? Here is
> the answer, with names and times."*
>
> 💬 *7:00: "Detecting fast is a robot's job. Proving compliance over time is AWS Config's job. In
> real life, you want both."*

### Expert bonus (3 minutes)

- **B1, the event the robot read.** CloudWatch Logs, `/aws/lambda/self-closing-door-fast-robot`: one
  JSON line per call (`openedBy`, `sourceIp`, `secondsOpen`). Then EventBridge, the rule's **event
  pattern**: `AuthorizeSecurityGroupIngress` and `ModifySecurityGroupRules`, write calls only. Why
  does the Lambda read the group again instead of trusting the event? (The two calls put the group
  ID in different places, and the current state is what matters.)
- **B2, the runbook.** Systems Manager > Automation > the execution: one `aws:executeScript` step,
  the role it assumed. Systems Manager > Documents > `AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules`
  > Content: the Python that runs. It removes **every** rule open to the world, on any port: fine
  here, dangerous on a public web server (it would close 443 too). Scope automatic remediations
  carefully.
- **B3, the configuration item.** In the timeline, open a configuration change: the JSON that AWS
  Config recorded (`ipPermissions` with `0.0.0.0/0`). The same with the CLI:
  `aws configservice get-resource-config-history --resource-type AWS::EC2::SecurityGroup --resource-id sg-...`
- **B4, the same rule elsewhere.** AWS Security Hub CSPM control **EC2.13** ("Security groups should
  not allow ingress from 0.0.0.0/0 or ::/0 to port 22") uses this same Config rule, `restricted-ssh`.

## Rehearsal checklist

AWS documents the mechanisms, not the delays. Measure once, and write the numbers here with the date
and the Region:

| Measure | What AWS says | Rehearsal (date, Region) |
|---|---|---|
| Deploy: recorder / trail created or reused | | |
| First evaluation of the rule after the deploy | Not documented | |
| Act 1: door closed after (open-door.sh, and the Lambda's `secondsOpen`) | CloudTrail to EventBridge: not documented | |
| Act 1: e-mail received after | | |
| Act 2: NON_COMPLIANT after | "runs evaluations ... when there is a change in configuration": no figure | |
| Act 2: remediation succeeded after (door closed after) | No figure | |

- [ ] **The console step** calls `AuthorizeSecurityGroupIngress` (the Lambda log shows `eventName`).
      If you edit an existing rule instead of adding one, it is `ModifySecurityGroupRules`: the robot
      handles it too, check that its log shows the group ID.
- [ ] **The remediation keeps the legitimate rules** (office SSH, VPC HTTPS).
- [ ] **The timeline** shows: the configuration changes, the CloudTrail events with your user and the
      roles of both robots, the compliance changes (needs `AWS::Config::ResourceCompliance` recorded).
- [ ] **Act 1 and Config:** with the fast robot on, did the rule ever go NON_COMPLIANT? Does the
      timeline show a configuration item with the open rule? (Decides what you say in act 3.)
- [ ] **The e-mails:** the wording of "[fast robot]" and "[compliance robot]" messages.
- [ ] **The console links** printed by the deploy script open the right pages (the Config console
      changes its addresses from time to time).
- [ ] **Organization trail** (Control Tower): the fast robot reacts.
- [ ] **Who closed the door** in CloudTrail: the session names of the Lambda role and of the
      remediation role (SSM Automation).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The fast robot never reacts | No trail logs in the Region (EventBridge then gets no CloudTrail event): redeploy with `--trail create`. Or its rule is disabled: `bash scripts/robot.sh on`. Look at its log group: no line at all means no event |
| The robot's log says `ignored: not the demo security group` | The rule was added to another security group: use `self-closing-door-backoffice` |
| The console says the rule already exists | The door is already open (a robot has not closed it yet): `bash scripts/status.sh` |
| The Config rule shows no result, or stays Compliant for long | The recorder is stopped or does not record security groups continuously (`bash scripts/status.sh`, last line). Force an evaluation: rule > Actions > **Re-evaluate** |
| NON_COMPLIANT, but the door stays open | Remediation status of the rule (or `status.sh`): FAILED? Systems Manager > Automation > the execution shows the error. After 3 failures in 60 seconds, Config adds a remediation exception: fix the cause, then remove the exception |
| Deploy fails: `MaxNumberOfConfigurationRecordersExceededException` | A recorder exists that the check did not see: `--recorder reuse` |
| Deploy fails on the delivery channel | A delivery channel already exists: set up AWS Config by hand, then `--recorder reuse` |
| Cleanup stops on the delivery channel | The recorder was still running: `aws configservice stop-configuration-recorder --configuration-recorder-name default`, then the cleanup again |
| No e-mail | Subscription not confirmed (look for the AWS Notifications message, and in spam) |
| PowerShell refuses to run the scripts | `powershell -ExecutionPolicy Bypass -File .\scripts\deploy.ps1` |

## Cost and cleanup

Estimates, check them for your Region ([AWS Config pricing](https://aws.amazon.com/config/pricing/),
[Systems Manager pricing](https://aws.amazon.com/systems-manager/pricing/)):

- **AWS Config:** US$0.003 per configuration item recorded (continuous recording), US$0.001 per rule
  evaluation. When the stack creates the recorder, it first records every security group of the
  Region once (30 groups: 9 cents), then a few items per demo. When it reuses yours, only the demo's
  changes.
- **SSM Automation:** US$0.002 per step, plus US$0.00003 per second of `aws:executeScript`: well under
  a cent per remediation.
- **Lambda, EventBridge, SNS e-mail:** fractions of a cent.
- **The trail, if the stack creates it:** the first copy of management events is free; a few
  kilobytes in S3.
- **The security group and the VPC:** free.

In total, a few cents. After class:

```bash
bash scripts/cleanup.sh            # same --region / --profile as for the deploy
```

```powershell
.\scripts\cleanup.ps1
```

- Everything of the stack goes: security group, VPC, both robots, Config rule and remediation, topic,
  roles, log group; and the recorder, delivery channel, trail and bucket **if the stack created them**
  (the script stops the recorder first, then empties and deletes the bucket kept on purpose).
- **What stays:** a recorder or a trail that existed before the demo (never touched; your recorder
  keeps the history of the deleted security group); CloudTrail Event history (90 days, free).

## Questions you will get

- **"Why not prevent it instead?"** You should, too: least privilege (who may edit security groups),
  guardrails, reviews. But prevention has gaps (an administrator, an emergency). Detective and
  corrective controls catch what gets through, and Config proves it over time.
- **"Is automatic remediation dangerous?"** It can be. This runbook removes every rule open to the
  world, on any port: on a public website, it would close 443. Scope it (here: one security group),
  test it, and prefer notification only where a human must decide.
- **"Does AWS Config see every change?"** With continuous recording, it records changes as they
  happen; with daily recording, one state per day. A change that lasts a few seconds may not show as
  its own configuration item: the CloudTrail events remain.
- **"Is this the same as Security Hub?"** Security Hub CSPM's control EC2.13 uses this same Config
  rule. Security Hub gathers the findings; AWS Config records and evaluates.

## Appendix: CLI equivalents of the console steps

```bash
SG=sg-0123456789abcdef0                       # the security group (deploy output)
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 22 --cidr 0.0.0.0/0   # open the door
aws events disable-rule --name self-closing-door-fast-robot                                          # fast robot off
aws configservice start-config-rules-evaluation --config-rule-names self-closing-door-restricted-ssh # Re-evaluate
aws configservice get-compliance-details-by-config-rule --config-rule-name self-closing-door-restricted-ssh
aws configservice describe-remediation-execution-status --config-rule-name self-closing-door-restricted-ssh
aws configservice get-resource-config-history --resource-type AWS::EC2::SecurityGroup --resource-id $SG
aws events enable-rule --name self-closing-door-fast-robot                                           # fast robot on
```

## What the AWS documentation says (checked 2026-12-17)

- [restricted-ssh](https://docs.aws.amazon.com/config/latest/developerguide/restricted-ssh.html): identifier
  `INCOMING_SSH_DISABLED`, resource type `AWS::EC2::SecurityGroup`, trigger "Configuration changes and
  Periodic", NON_COMPLIANT for SSH from `0.0.0.0/0` or `::/0`.
- [AWSConfigRemediation-RemoveUnrestrictedSourceIngressRules](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-remove-unrestricted-source-ingress.html):
  parameters `AutomationAssumeRole` and `SecurityGroupId` (both required); role permissions
  `ssm:StartAutomationExecution`, `ssm:GetAutomationExecution`, `ec2:DescribeSecurityGroups`,
  `ec2:RevokeSecurityGroupIngress`.
- [AWS-DisablePublicAccessForSecurityGroup](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-disablepublicaccessforsecuritygroup.html):
  not used, it "fails with an InvalidPermission.NotFound error" in a non-default VPC unless all four
  open patterns exist.
- [Remediation configuration](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-config-remediationconfiguration.html):
  `MaximumAutomaticAttempts` 1 to 25 (default 5), `RetryAttemptSeconds` (default 60);
  [auto remediation](https://docs.aws.amazon.com/config/latest/developerguide/setup-autoremediation.html)
  "can be initiated even for compliant resources" (stale snapshot).
- [Configuration recorder](https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html):
  "only one customer managed configuration recorder for each AWS account for each AWS Region";
  [DescribeConfigurationRecorders](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html)
  without a name returns the customer managed one.
- [Compliance history](https://docs.aws.amazon.com/config/latest/developerguide/view-manage-resource-console.html):
  compliance events in the timeline need `AWS::Config::ResourceCompliance` recorded.
- [CloudTrail events in EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html):
  "you must enable a CloudTrail trail with logging"; write management events match a rule in the
  default `ENABLED` state.
- [Security Hub CSPM EC2.13](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html):
  uses the Config rule `restricted-ssh`.

## Under the hood

```bash
python -m unittest discover -s tests -v
```

The tests run the Lambda's inline code (read from `template.yaml`) with fake EC2 and SNS clients, every
script in bash and in Windows PowerShell against a fake AWS CLI (`tests/fake_aws.py`: it applies the
real `--query` expressions and never calls AWS), and check that the scripts only use outputs the
template has. Needs PyYAML and boto3 (or jmespath and botocore).

## License

[MIT](LICENSE)
