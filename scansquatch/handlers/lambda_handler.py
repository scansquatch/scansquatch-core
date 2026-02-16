import json
import os
from typing import Dict, Any

from scansquatch.services.aws_service import process_aws_s3_object

def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    print(f"Received event: {json.dumps(event)}")
    
    source = event.get('source')
    detail_type = event.get('detail-type')
    
    # 1. Check for AWS S3 Event via EventBridge
    if source == 'aws.s3' and detail_type == 'Object Created':
        detail = event.get('detail', {})
        bucket_name = detail.get('bucket', {}).get('name')
        object_key = detail.get('object', {}).get('key')
        
        region = event.get('region', os.environ.get('AWS_REGION', 'us-east-1'))
        
        result = process_aws_s3_object(bucket_name, object_key, region)
        
        if result.get('status') == 'FAILED':
             return {'statusCode': 500, 'body': json.dumps(result)}
        else:
             return {'statusCode': 200, 'body': json.dumps(result)}

    return {'statusCode': 400, 'body': json.dumps('Unsupported or ignored event source')}
