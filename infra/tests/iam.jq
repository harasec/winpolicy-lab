def statement($name):
  [.Statement[] | select(.Sid == $name)] |
  if length == 1 then .[0] else error($name) end;
def equals($key): .Condition.StringEquals[$key];
def project($key): equals($key + "/Project") == "winpolicy-lab";
def allows($action):
  [.Statement[] | select(.Effect == "Allow" and
    (([.Action] | flatten | index($action)) != null)) | .Sid] | sort;

(statement("StayInTokyo") |
  .Effect == "Deny" and .Resource == "*" and
  .NotAction == ["iam:PassRole","sts:GetCallerIdentity"] and
  .Condition.StringNotEquals["aws:RequestedRegion"] == "ap-northeast-1") and
(statement("DenyOtherInstanceAttributes") |
  .Effect == "Deny" and .Action == "ec2:DescribeInstanceAttribute" and
  .Resource == "arn:aws:ec2:ap-northeast-1:${ACCOUNT_ID}:instance/*" and
  .Condition == {StringNotEquals:{"ec2:ResourceTag/Project":"winpolicy-lab"}}) and
(allows("ec2:RunInstances") == ["LaunchAmazonImages","LaunchEncryptedLabVolume",
  "LaunchLabInstance","LaunchLabNic","UseLabNetworkAndTemplate"]) and
(statement("LaunchLabInstance") |
  project("aws:RequestTag") and equals("ec2:InstanceType") == "t3.medium" and
  equals("ec2:MetadataHttpTokens") == "required" and
  .Condition.NumericLessThanEquals["ec2:MetadataHttpPutResponseHopLimit"] == "1") and
(statement("LaunchEncryptedLabVolume") |
  project("aws:RequestTag") and .Condition.Bool["ec2:Encrypted"] == "true" and
  .Condition.NumericLessThanEquals["ec2:VolumeSize"] == "50" and
  equals("ec2:VolumeType") == "gp3" and
  .Condition.NumericLessThanEqualsIfExists == {"ec2:VolumeIops":"3000","ec2:VolumeThroughput":"125"}) and
(statement("LaunchLabNic") | project("aws:RequestTag")) and
(statement("LaunchAmazonImages") | equals("ec2:Owner") == "amazon") and
(statement("UseLabNetworkAndTemplate") |
  project("aws:ResourceTag") and
  ([.Resource[] | split(":")[-1]] | sort) == ["launch-template/*","security-group/*","subnet/*"]) and
(statement("ManageLabInstances") | project("aws:ResourceTag")) and
(statement("SetOnlyShutdownBehavior") | project("aws:ResourceTag") and
  .Condition.StringEqualsIgnoreCase["ec2:Attribute"] == "instanceInitiatedShutdownBehavior") and
(allows("ec2:CreateTags") == ["TagOnlyDuringLaunch"]) and
(statement("TagOnlyDuringLaunch") | equals("ec2:CreateAction") == "RunInstances" and project("aws:RequestTag")) and
(allows("iam:PassRole") == ["PassLabRoleToEc2"]) and
(statement("PassLabRoleToEc2") |
  .Resource == "arn:aws:iam::${ACCOUNT_ID}:role/winpolicy-lab-ec2" and
  equals("iam:PassedToService") == "ec2.amazonaws.com") and
(allows("ssm:SendCommand") == ["CommandDocument","CommandsOnLabInstances"]) and
(allows("ssm:StartSession") == ["SessionDocuments","SessionsOnLabInstances"]) and
(statement("SessionsOnLabInstances") | project("ssm:resourceTag")) and
(statement("CommandsOnLabInstances") | project("ssm:resourceTag")) and
(statement("SessionDocuments") | .Resource == [
  "arn:aws:ssm:ap-northeast-1::document/AWS-StartPortForwardingSession",
  "arn:aws:ssm:ap-northeast-1:${ACCOUNT_ID}:document/SSM-SessionManagerRunShell"]) and
(statement("CommandDocument") |
  .Resource == "arn:aws:ssm:ap-northeast-1::document/AWS-RunPowerShellScript") and
(allows("ssm:TerminateSession") == ["EndOwnSessions"]) and
(statement("EndOwnSessions") |
  .Resource == "arn:aws:ssm:ap-northeast-1:${ACCOUNT_ID}:session/*" and
  .Condition == {StringEquals:{"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}"}}) and
(allows("ssmmessages:OpenDataChannel") == ["OpenOwnSessions"]) and
(statement("OpenOwnSessions") |
  .Resource == "arn:aws:ssm:ap-northeast-1:${ACCOUNT_ID}:session/*" and
  .Condition == {StringEquals:{"ssm:resourceTag/aws:ssmmessages:session-id":"${aws:userid}"}}) and
all(.Statement[] | select(.Effect == "Allow") | [.Action] | flatten[];
  test("^(ec2:(Describe\\*|RunInstances|StartInstances|StopInstances|RebootInstances|TerminateInstances|GetConsoleOutput|ModifyInstanceAttribute|CreateTags)|iam:PassRole|ssm:(DescribeInstanceInformation|GetCommandInvocation|SendCommand|StartSession|TerminateSession)|ssmmessages:OpenDataChannel|kms:(CreateGrant|Decrypt|DescribeKey|GenerateDataKeyWithoutPlaintext|ReEncrypt\\*))$"))
