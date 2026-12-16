import boto3
import json
import os
from datetime import datetime, timezone

def lambda_handler(event, context):
    try:
        # Get instance ID directly from event
        instance_id = event['instance_id']
        
        # Initialize AWS clients
        ec2 = boto3.client('ec2')
        iam = boto3.client('iam')
        sns = boto3.client('sns')

        # Step 1: Create forensic snapshot WHILE INSTANCE IS RUNNING
        snapshot_ids = create_forensic_snapshot(ec2, instance_id)

        # Step 2: Remove IAM instance profile
        remove_instance_profile(ec2, iam, instance_id)

        # Step 3: Move to isolation security group
        move_to_isolation(ec2, instance_id)

        incident_details = {
            'instance_id': instance_id,
            'snapshot_ids': snapshot_ids,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'actions_taken': [
                'Created forensic snapshots of all attached EBS volumes',
                'Removed IAM instance profile', 
                'Moved to isolation security group - instance remains running for memory forensics'
            ]
        }

        # Step 4: Notify security team
        notify_security_team(sns, incident_details)

        return {
            'statusCode': 200,
            'body': json.dumps(incident_details)
        }

    except Exception as e:
        print(f"Error during containment process: {str(e)}")
        raise

def create_forensic_snapshot(ec2_client, instance_id):
    """Snapshot every EBS volume attached to the instance and return the snapshot IDs.

    create_snapshot takes no encryption arguments: a snapshot inherits its volume's encryption.
    If a volume is unencrypted and SNAPSHOT_KMS_KEY_ID is set, the evidence copy is re-encrypted
    with copy_snapshot and the copy's ID is returned.
    """
    response = ec2_client.describe_instances(InstanceIds=[instance_id])
    mappings = response['Reservations'][0]['Instances'][0].get('BlockDeviceMappings', [])
    kms_key_id = os.environ.get('SNAPSHOT_KMS_KEY_ID')
    now = datetime.now(timezone.utc).isoformat()
    snapshot_ids = []
    for mapping in mappings:
        if 'Ebs' not in mapping:
            continue
        volume_id = mapping['Ebs']['VolumeId']
        tags = [{
            'ResourceType': 'snapshot',
            'Tags': [
                {'Key': 'Purpose', 'Value': 'Forensics'},
                {'Key': 'SourceInstance', 'Value': instance_id},
                {'Key': 'SourceVolume', 'Value': volume_id},
                {'Key': 'DeviceName', 'Value': mapping.get('DeviceName', '')},
                {'Key': 'CreationTime', 'Value': now},
            ]
        }]
        snapshot = ec2_client.create_snapshot(
            VolumeId=volume_id,
            Description=f'Forensic snapshot of {volume_id} on running instance {instance_id}',
            TagSpecifications=tags,
        )
        snapshot_id = snapshot['SnapshotId']
        if kms_key_id and not snapshot.get('Encrypted', False):
            ec2_client.get_waiter('snapshot_completed').wait(SnapshotIds=[snapshot_id])
            copy = ec2_client.copy_snapshot(
                SourceSnapshotId=snapshot_id,
                SourceRegion=ec2_client.meta.region_name,
                Encrypted=True,
                KmsKeyId=kms_key_id,
                Description=f'Encrypted forensic copy of {snapshot_id}',
                TagSpecifications=tags,
            )
            snapshot_id = copy['SnapshotId']
        snapshot_ids.append(snapshot_id)
    return snapshot_ids

def remove_instance_profile(ec2_client, iam_client, instance_id):
    response = ec2_client.describe_iam_instance_profile_associations(
        Filters=[{'Name': 'instance-id', 'Values': [instance_id]}]
    )
    
    if response['IamInstanceProfileAssociations']:
        association_id = response['IamInstanceProfileAssociations'][0]['AssociationId']
        ec2_client.disassociate_iam_instance_profile(AssociationId=association_id)

def move_to_isolation(ec2_client, instance_id):
    ISOLATION_SG = os.environ['ISOLATION_SECURITY_GROUP_ID']
    
    ec2_client.modify_instance_attribute(
        InstanceId=instance_id,
        Groups=[ISOLATION_SG]
    )

def notify_security_team(sns_client, incident_details):
    sns_client.publish(
        TopicArn=os.environ['SECURITY_TEAM_SNS_TOPIC'],
        Subject=f"CRITICAL: Security Incident - Instance {incident_details['instance_id']}",
        Message=json.dumps(incident_details, indent=2)
    )
