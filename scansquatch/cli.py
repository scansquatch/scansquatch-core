import click
import os
import boto3
from scansquatch.services.aws_service import process_aws_s3_object
from scansquatch.db.dynamodb import DynamoDBMalwareDB


@click.group()
def cli():
    pass


@cli.command()
@click.option("--bucket", required=True, help="S3 Bucket Name")
@click.option("--key", required=True, help="Object Key")
@click.option("--region", default="us-east-1", help="AWS Region")
@click.option("--table", default="malware-hashes", help="DynamoDB Table Name")
def scan(bucket, key, region, table):
    """
    Manually scan a file in S3.
    """
    os.environ["MALWARE_TABLE_NAME"] = table
    # This assumes appropriate AWS credentials are set in environment
    result = process_aws_s3_object(bucket, key, region)
    print(f"Result: {result}")


@cli.command()
@click.option("--hash", required=True, help="SHA256 Hash to add")
@click.option("--info", default="Malware detected", help="Info about the malware")
@click.option("--table", default="malware-hashes", help="DynamoDB Table Name")
@click.option("--region", default="us-east-1", help="AWS Region")
def add_hash(hash, info, table, region):
    """
    Add a hash to the malware database.
    """
    dynamodb = boto3.resource("dynamodb", region_name=region)
    table_resource = dynamodb.Table(table)
    try:
        table_resource.put_item(Item={"sha256_hash": hash, "info": info})
        click.echo(f"Added hash {hash} to {table}")
    except Exception as e:
        click.echo(f"Error adding hash: {e}")


@cli.command()
@click.option("--table", default="malware-hashes", help="DynamoDB Table Name")
@click.option("--region", default="us-east-1", help="AWS Region")
def init_db(table, region):
    """
    Initialize the DynamoDB table (for local testing mostly).
    """
    dynamodb = boto3.resource("dynamodb", region_name=region)
    try:
        table = dynamodb.create_table(
            TableName=table,
            KeySchema=[{"AttributeName": "sha256_hash", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "sha256_hash", "AttributeType": "S"}
            ],
            ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5},
        )
        table.wait_until_exists()
        click.echo(f"Created table {table.name}")
    except Exception as e:
        click.echo(f"Error creating table (might already exist): {e}")


@cli.command()
@click.option("--file", required=True, help="Local path to the malware file")
@click.option("--bucket", required=True, help="S3 Bucket to upload to")
@click.option("--table", default="malware-hashes", help="DynamoDB Table Name")
@click.option("--region", default="us-east-1", help="AWS Region")
def live_test(file, bucket, table, region):
    """
    Uploads a local file to S3 and triggers a scan against the remote DynamoDB.
    Useful for live testing with real AWS resources.
    """
    import hashlib

    s3 = boto3.client("s3", region_name=region)
    file_name = os.path.basename(file)

    # 1. Calculate Hash locally (for verification/logging)
    with open(file, "rb") as f:
        file_content = f.read()

    sha256_hash = hashlib.sha256(file_content).hexdigest()
    click.echo(f"Local File Hash: {sha256_hash}")

    # 2. Upload to S3
    try:
        click.echo(f"Uploading {file} to s3://{bucket}/{file_name}...")
        s3.put_object(Bucket=bucket, Key=file_name, Body=file_content)
        click.echo("Upload successful.")
    except Exception as e:
        click.echo(f"Error uploading to S3: {e}")
        return

    # 3. Trigger Scan
    os.environ["MALWARE_TABLE_NAME"] = table
    click.echo("Triggering scan...")
    result = process_aws_s3_object(bucket, file_name, region)
    click.echo(f"Scan Result: {result}")


if __name__ == "__main__":
    cli()
