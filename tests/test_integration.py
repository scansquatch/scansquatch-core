import boto3
import hashlib
import json
import os
import pytest
from click.testing import CliRunner
from moto import mock_aws
from scansquatch.cli import cli
from scansquatch.services.aws_service import process_aws_s3_object

TABLE_NAME = "malware-hashes"


@mock_aws
def test_full_flow_threat_found():
    # Setup
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"

    s3 = boto3.client("s3", region_name="us-east-1")
    dynamodb = boto3.resource("dynamodb", region_name="us-east-1")

    # Create Bucket
    bucket_name = "test-bucket"
    s3.create_bucket(Bucket=bucket_name)

    # Create DynamoDB Table
    table = dynamodb.create_table(
        TableName=TABLE_NAME,
        KeySchema=[{"AttributeName": "sha256_hash", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sha256_hash", "AttributeType": "S"}],
        ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
    )

    # Add a known malware hash
    malware_content = b"malware_content"
    import hashlib

    malware_hash = hashlib.sha256(malware_content).hexdigest()
    table.put_item(Item={"sha256_hash": malware_hash, "info": "Test Virus"})

    # Upload object to S3
    key = "suspicious_file.txt"
    s3.put_object(Bucket=bucket_name, Key=key, Body=malware_content)

    # ACTION: Run scan
    result = process_aws_s3_object(bucket_name, key, TABLE_NAME)

    # ASSERT
    assert result["status"] == "THREATS_FOUND"
    assert result["hash"] == malware_hash

    # Check Tags
    tags = s3.get_object_tagging(Bucket=bucket_name, Key=key)
    tag_dict = {t["Key"]: t["Value"] for t in tags["TagSet"]}

    assert tag_dict.get("GuardDutyMalwareScanStatus") == "THREATS_FOUND"
    print("Test passed: Threat correctly identified and tagged.")


@mock_aws
def test_full_flow_no_threat():
    # Setup
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"

    s3 = boto3.client("s3", region_name="us-east-1")
    dynamodb = boto3.resource("dynamodb", region_name="us-east-1")

    # Create Bucket & Table
    bucket_name = "test-bucket-safe"
    s3.create_bucket(Bucket=bucket_name)
    table = dynamodb.create_table(
        TableName=TABLE_NAME,
        KeySchema=[{"AttributeName": "sha256_hash", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sha256_hash", "AttributeType": "S"}],
        ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
    )

    # Upload safe content
    safe_content = b"safe_content"
    key = "safe_file.txt"
    s3.put_object(Bucket=bucket_name, Key=key, Body=safe_content)

    # ACTION: Run scan
    result = process_aws_s3_object(bucket_name, key, TABLE_NAME)

    # ASSERT
    assert result["status"] == "NO_THREATS_FOUND"

    # Check Tags
    tags = s3.get_object_tagging(Bucket=bucket_name, Key=key)
    tag_dict = {t["Key"]: t["Value"] for t in tags["TagSet"]}

    assert tag_dict.get("GuardDutyMalwareScanStatus") == "NO_THREATS_FOUND"
    print("Test passed: Safe file correctly handled.")


@mock_aws
def test_cli_scan_uses_table_option():
    # Setup: a table with a non-default name, so the scan must use --table
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
    custom_table = "custom-malware-hashes"

    s3 = boto3.client("s3", region_name="us-east-1")
    dynamodb = boto3.resource("dynamodb", region_name="us-east-1")

    bucket_name = "test-bucket-cli"
    s3.create_bucket(Bucket=bucket_name)
    table = dynamodb.create_table(
        TableName=custom_table,
        KeySchema=[{"AttributeName": "sha256_hash", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sha256_hash", "AttributeType": "S"}],
        ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
    )

    malware_content = b"cli_malware_content"
    malware_hash = hashlib.sha256(malware_content).hexdigest()
    table.put_item(Item={"sha256_hash": malware_hash, "info": "Test Virus"})

    key = "cli_file.bin"
    s3.put_object(Bucket=bucket_name, Key=key, Body=malware_content)

    # ACTION: Run the CLI scan command
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            "--bucket",
            bucket_name,
            "--key",
            key,
            "--table",
            custom_table,
            "--region",
            "us-east-1",
        ],
    )

    # ASSERT
    assert result.exit_code == 0, result.output
    tags = s3.get_object_tagging(Bucket=bucket_name, Key=key)
    tag_dict = {t["Key"]: t["Value"] for t in tags["TagSet"]}
    assert tag_dict.get("GuardDutyMalwareScanStatus") == "THREATS_FOUND"
