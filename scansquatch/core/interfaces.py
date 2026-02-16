from abc import ABC, abstractmethod
from typing import Dict, Any, Optional


class CloudStorageProvider(ABC):
    @abstractmethod
    def get_object_metadata(self, storage_path: str) -> Dict[str, Any]:
        """
        Retrieve metadata for an object.
        """
        pass

    @abstractmethod
    def get_object_content(self, storage_path: str) -> bytes:
        """
        Retrieve the content of an object.
        """
        pass

    @abstractmethod
    def tag_object(self, storage_path: str, tags: Dict[str, str]) -> None:
        """
        Apply tags to an object.
        """
        pass

    @abstractmethod
    def update_object_metadata(
        self, storage_path: str, metadata: Dict[str, str]
    ) -> None:
        """
        Update metadata of an object.
        """
        pass


class MalwareDB(ABC):
    @abstractmethod
    def check_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """
        Check if a file hash exists in the database.
        Returns metadata if found, None otherwise.
        """
        pass
