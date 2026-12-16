import json

import boto3
from moto import mock_aws

from conftest import load

ec2c = load("aws/incident-response/containment/ec2_containment.py", "ec2_containment")


def _setup(monkeypatch, kms=False):
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    iso = ec2.create_security_group(GroupName="isolation", Description="no rules", VpcId=vpc)["GroupId"]
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                             BlockDeviceMappings=[{"DeviceName": "/dev/sdf", "Ebs": {"VolumeSize": 8}}])
    iid = inst["Instances"][0]["InstanceId"]
    az = inst["Instances"][0]["Placement"]["AvailabilityZone"]
    vol = ec2.create_volume(Size=4, AvailabilityZone=az)["VolumeId"]
    ec2.attach_volume(VolumeId=vol, InstanceId=iid, Device="/dev/sdg")
    topic = boto3.client("sns", region_name="us-east-1").create_topic(Name="sec")["TopicArn"]
    monkeypatch.setenv("ISOLATION_SECURITY_GROUP_ID", iso)
    monkeypatch.setenv("SECURITY_TEAM_SNS_TOPIC", topic)
    if kms:
        key = boto3.client("kms", region_name="us-east-1").create_key()["KeyMetadata"]["KeyId"]
        monkeypatch.setenv("SNAPSHOT_KMS_KEY_ID", key)
    else:
        monkeypatch.delenv("SNAPSHOT_KMS_KEY_ID", raising=False)
    return ec2, iid, iso


@mock_aws
def test_isolates_instance_and_snapshots_every_volume(monkeypatch):
    ec2, iid, iso = _setup(monkeypatch)
    result = ec2c.lambda_handler({"instance_id": iid}, None)
    body = json.loads(result["body"])

    inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    volumes = [m["Ebs"]["VolumeId"] for m in inst["BlockDeviceMappings"]]
    assert [g["GroupId"] for g in inst["SecurityGroups"]] == [iso]
    assert inst["State"]["Name"] == "running"  # kept running for memory forensics
    assert len(body["snapshot_ids"]) == len(volumes) >= 2

    snaps = ec2.describe_snapshots(SnapshotIds=body["snapshot_ids"])["Snapshots"]
    assert {s["VolumeId"] for s in snaps} == set(volumes)
    tags = {t["Key"]: t["Value"] for t in snaps[0]["Tags"]}
    assert tags["Purpose"] == "Forensics" and tags["SourceInstance"] == iid


@mock_aws
def test_unencrypted_volumes_get_an_encrypted_copy(monkeypatch):
    ec2, iid, _ = _setup(monkeypatch, kms=True)
    body = json.loads(ec2c.lambda_handler({"instance_id": iid}, None)["body"])
    snaps = ec2.describe_snapshots(SnapshotIds=body["snapshot_ids"])["Snapshots"]
    assert all(s["Encrypted"] for s in snaps)


@mock_aws
def test_removes_instance_profile(monkeypatch):
    ec2, iid, _ = _setup(monkeypatch)
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="app", AssumeRolePolicyDocument="{}")
    iam.create_instance_profile(InstanceProfileName="app")
    iam.add_role_to_instance_profile(InstanceProfileName="app", RoleName="app")
    ec2.associate_iam_instance_profile(IamInstanceProfile={"Name": "app"}, InstanceId=iid)

    ec2c.lambda_handler({"instance_id": iid}, None)

    assocs = ec2.describe_iam_instance_profile_associations(
        Filters=[{"Name": "instance-id", "Values": [iid]}])["IamInstanceProfileAssociations"]
    assert not [a for a in assocs if a.get("State") == "associated"]
