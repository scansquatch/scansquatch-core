import os
import boto3
from typing import Dict, Any, Optional

from scansquatch.core.scanner import Scanner
from scansquatch.providers.aws.s3_storage_provider import S3StorageProvider
from scansquatch.db.dynamodb import DynamoDBMalwareDB

def process_aws_s3_object(bucket_name: str, object_key: str, region: str = 'us-east-1') -> Dict[str, Any]:
    """
    Core function to process scanning of an AWS S3 object.
    Can be called from Lambda handler or CLI.
    """
    if not bucket_name or not object_key:
        print("Missing bucket or object key.")
        return {'status': 'FAILED', 'message': 'Missing bucket or object key'}
        
    try:
        malware_table_name = os.environ.get('MALWARE_TABLE_NAME', 'malware-hashes')
        
        storage_provider = S3StorageProvider(bucket_name, region_name=region)
        db_provider = DynamoDBMalwareDB(malware_table_name, region_name=region)
        
        scanner = Scanner(storage_provider, db_provider)
        scan_result = scanner.scan_object(object_key)
        
        print(f"Scan result for s3://{bucket_name}/{object_key}: {scan_result}")
        return scan_result

    except Exception as e:
        print(f"Error processing object {object_key} in {bucket_name}: {e}")
        return {'status': 'FAILED', 'error': str(e)}
