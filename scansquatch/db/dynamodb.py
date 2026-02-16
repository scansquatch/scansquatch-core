import boto3
from typing import Dict, Any, Optional
from scansquatch.core.interfaces import MalwareDB

class DynamoDBMalwareDB(MalwareDB):
    def __init__(self, table_name: str, region_name: str = 'us-east-1'):
        self.table_name = table_name
        self.dynamodb = boto3.resource('dynamodb', region_name=region_name)
        self.table = self.dynamodb.Table(table_name)
        self.hash_key_name = 'sha256_hash'

    def check_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """
        Check if a file hash exists in the DynamoDB table.
        Assumes the primary key is 'hash'.
        """
        try:
            response = self.table.get_item(Key={self.hash_key_name: file_hash})
            if 'Item' in response:
                return response['Item']
            return None
        except Exception as e:
            # In a real app, log this error
            print(f"Error checking hash in DynamoDB: {e}")
            return None
