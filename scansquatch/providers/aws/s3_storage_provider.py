import boto3
from typing import Dict, Any, Optional
from scansquatch.core.interfaces import CloudStorageProvider

class S3StorageProvider(CloudStorageProvider):
    def __init__(self, bucket: str, region_name: str = 'us-east-1'):
        self.bucket = bucket
        self.s3_client = boto3.client('s3', region_name=region_name)

    def get_object_metadata(self, storage_path: str) -> Dict[str, Any]:
        """
        Calls head_object to get metadata.
        """
        try:
            response = self.s3_client.head_object(Bucket=self.bucket, Key=storage_path)
            return response.get('Metadata', {})
        except Exception:
            return {}

    def get_object_content(self, storage_path: str) -> bytes:
        response = self.s3_client.get_object(Bucket=self.bucket, Key=storage_path)
        return response['Body'].read()

    def tag_object(self, storage_path: str, tags: Dict[str, str]) -> None:
        tag_set = [{'Key': k, 'Value': v} for k, v in tags.items()]
        self.s3_client.put_object_tagging(
            Bucket=self.bucket,
            Key=storage_path,
            Tagging={'TagSet': tag_set}
        )

    def update_object_metadata(self, storage_path: str, metadata: Dict[str, str]) -> None:
        """
        To update metadata in S3, you must copy the object to itself with new metadata.
        This is a bit heavy, but required.
        """
        # First get existing metadata so we don't wipe it unless intended
        existing_meta = self.get_object_metadata(storage_path)
        existing_meta.update(metadata)
        
        self.s3_client.copy_object(
            Bucket=self.bucket,
            Key=storage_path,
            CopySource={'Bucket': self.bucket, 'Key': storage_path},
            Metadata=existing_meta,
            MetadataDirective='REPLACE'
        )
