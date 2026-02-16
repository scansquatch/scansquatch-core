import hashlib
from typing import Optional, Dict

class Scanner:
    def __init__(self, storage_provider, malware_db):
        self.storage_provider = storage_provider
        self.malware_db = malware_db

    def calculate_sha256(self, content: bytes) -> str:
        sha256_hash = hashlib.sha256(content).hexdigest()
        return sha256_hash

    def scan_object(self, storage_path: str) -> Dict[str, str]:
        """
        Scans an object for malware.
        Returns the scan result.
        """
        scan_status = "FAILED"
        file_hash = None
        
        try:
            # 1. Check if hash exists in metadata
            metadata = self.storage_provider.get_object_metadata(storage_path)
            # The prompt says: "check headobject to see if the sha256 is availalbe"
            # It's usually x-amz-meta-sha256 or similar if user added it, or ETag (md5)
            # We will look for 'sha256' key in metadata dict.
            file_hash = metadata.get('sha256')

            if not file_hash:
                # 2. If not, fetch content and calculate hash
                content = self.storage_provider.get_object_content(storage_path)
                file_hash = self.calculate_sha256(content)

            # 3. Check hash against DB
            match = self.malware_db.check_hash(file_hash)
            
            if match:
                scan_status = "THREATS_FOUND"
            else:
                scan_status = "NO_THREATS_FOUND"

        except Exception as e:
            print(f"Error scanning object: {e}")
            scan_status = "FAILED"

        # 4. Tag the object
        try:
            self.storage_provider.tag_object(storage_path, {
                'GuardDutyMalwareScanStatus': scan_status
            })
        except Exception as e:
             print(f"Error tagging object: {e}")
             # If tagging fails, we should still return the status but note it failed to tag?
             # For now, let's keep it simple.

        return {
            'status': scan_status,
            'hash': file_hash
        }
