# Containment Lambdas

One Lambda per AWS service. Each preserves evidence first, then isolates the resource, then notifies the security team over SNS. See the runbook next to each function for its event format, environment variables and IAM permissions.

| Service | Code | Runbook |
| --- | --- | --- |
| EC2 | [ec2_containment.py](ec2_containment.py) | [EC2.md](EC2.md) |
| ECS | [ecs_containment.py](ecs_containment.py) | [ECS.md](ECS.md) |
| EKS | [eks_containment.py](eks_containment.py) | [EKS.md](EKS.md), [layer](EKS_LAMBDA_LAYER.md) |
| IAM | [iam_containment.py](iam_containment.py) | [IAM.md](IAM.md) |
| S3 | [s3_containment.py](s3_containment.py) | [S3.md](S3.md) |
| RDS | runbook only | [RDS.md](RDS.md) |
