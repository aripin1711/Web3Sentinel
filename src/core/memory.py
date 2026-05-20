"""Shared memory / state store for inter-agent communication.

Provides a thread-safe in-memory key-value store with TTL support,
pub/sub notifications, and namespaced storage for multi-agent coordination.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


@dataclass
class MemoryEntry:
    """A single entry in the shared memory store.

    Attributes:
        key: Unique key for the entry.
        value: Stored value (any JSON-serializable type).
        created_at: Unix timestamp when entry was created.
        ttl: Time-to-live in seconds (0 = no expiry).
        namespace: Namespace for logical grouping.
        metadata: Additional metadata.
    """

    key: str
    value: Any
    created_at: float = field(default_factory=time.time)
    ttl: float = 0.0
    namespace: str = "default"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        """Check if this entry has expired.

        Returns:
            True if the entry has exceeded its TTL.
        """
        if self.ttl <= 0:
            return False
        return (time.time() - self.created_at) > self.ttl

    @property
    def full_key(self) -> str:
        """Get the fully qualified key with namespace.

        Returns:
            Namespace-qualified key string.
        """
        return f"{self.namespace}:{self.key}"


class SharedMemory:
    """Thread-safe shared memory store for agent coordination.

    Provides namespaced key-value storage with TTL, pub/sub messaging,
    and list/set operations for complex multi-agent workflows.

    Attributes:
        _store: Internal storage dictionary.
        _subscribers: Event subscribers by topic.
        _lock: Asyncio lock for thread safety.
    """

    def __init__(self):
        """Initialize the shared memory store."""
        self._store: dict[str, MemoryEntry] = {}
        self._subscribers: dict[str, list[Callable]] = defaultdict(list)
        self._lock = asyncio.Lock()
        self._stats = {"reads": 0, "writes": 0, "deletes": 0, "hits": 0, "misses": 0}

    async def set(
        self,
        key: str,
        value: Any,
        namespace: str = "default",
        ttl: float = 0.0,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        """Store a value in shared memory.

        Args:
            key: Storage key.
            value: Value to store.
            namespace: Logical namespace.
            ttl: Time-to-live in seconds (0 = no expiry).
            metadata: Optional metadata dictionary.
        """
        async with self._lock:
            entry = MemoryEntry(
                key=key,
                value=value,
                ttl=ttl,
                namespace=namespace,
                metadata=metadata or {},
            )
            self._store[entry.full_key] = entry
            self._stats["writes"] += 1
            await self._notify(f"memory:{namespace}:set", {"key": key, "value": value})

    async def get(
        self, key: str, namespace: str = "default", default: Any = None
    ) -> Any:
        """Retrieve a value from shared memory.

        Args:
            key: Storage key.
            namespace: Logical namespace.
            default: Default value if key not found.

        Returns:
            Stored value or default.
        """
        async with self._lock:
            full_key = f"{namespace}:{key}"
            self._stats["reads"] += 1
            entry = self._store.get(full_key)
            if entry is None:
                self._stats["misses"] += 1
                return default
            if entry.is_expired:
                del self._store[full_key]
                self._stats["misses"] += 1
                return default
            self._stats["hits"] += 1
            return entry.value

    async def delete(self, key: str, namespace: str = "default") -> bool:
        """Delete an entry from shared memory.

        Args:
            key: Storage key.
            namespace: Logical namespace.

        Returns:
            True if the entry existed and was deleted.
        """
        async with self._lock:
            full_key = f"{namespace}:{key}"
            if full_key in self._store:
                del self._store[full_key]
                self._stats["deletes"] += 1
                await self._notify(
                    f"memory:{namespace}:delete", {"key": key}
                )
                return True
            return False

    async def exists(self, key: str, namespace: str = "default") -> bool:
        """Check if a key exists and is not expired.

        Args:
            key: Storage key.
            namespace: Logical namespace.

        Returns:
            True if the key exists and is valid.
        """
        full_key = f"{namespace}:{key}"
        entry = self._store.get(full_key)
        if entry is None:
            return False
        if entry.is_expired:
            async with self._lock:
                del self._store[full_key]
            return False
        return True

    async def keys(self, namespace: str = "default") -> list[str]:
        """List all keys in a namespace.

        Args:
            namespace: Namespace to list.

        Returns:
            List of key strings (without namespace prefix).
        """
        prefix = f"{namespace}:"
        result = []
        for full_key, entry in self._store.items():
            if full_key.startswith(prefix) and not entry.is_expired:
                result.append(entry.key)
        return result

    async def values(self, namespace: str = "default") -> list[Any]:
        """List all values in a namespace.

        Args:
            namespace: Namespace to list.

        Returns:
            List of stored values.
        """
        prefix = f"{namespace}:"
        result = []
        for full_key, entry in self._store.items():
            if full_key.startswith(prefix) and not entry.is_expired:
                result.append(entry.value)
        return result

    async def increment(
        self, key: str, amount: float = 1.0, namespace: str = "default"
    ) -> float:
        """Atomically increment a numeric value.

        Args:
            key: Storage key.
            amount: Amount to increment by.
            namespace: Logical namespace.

        Returns:
            New value after increment.
        """
        async with self._lock:
            full_key = f"{namespace}:{key}"
            entry = self._store.get(full_key)
            current = 0.0
            if entry and not entry.is_expired:
                current = float(entry.value)
            new_value = current + amount
            self._store[full_key] = MemoryEntry(
                key=key, value=new_value, namespace=namespace
            )
            return new_value

    async def append_to_list(
        self, key: str, value: Any, namespace: str = "default", max_size: int = 10000
    ) -> list:
        """Append a value to a list stored at key.

        Args:
            key: Storage key.
            value: Value to append.
            namespace: Logical namespace.
            max_size: Maximum list size before truncation.

        Returns:
            Updated list.
        """
        async with self._lock:
            full_key = f"{namespace}:{key}"
            entry = self._store.get(full_key)
            current_list = []
            if entry and not entry.is_expired and isinstance(entry.value, list):
                current_list = entry.value
            current_list.append(value)
            if len(current_list) > max_size:
                current_list = current_list[-max_size:]
            self._store[full_key] = MemoryEntry(
                key=key, value=current_list, namespace=namespace
            )
            return current_list

    async def add_to_set(
        self, key: str, value: Any, namespace: str = "default"
    ) -> int:
        """Add a value to a set stored at key.

        Args:
            key: Storage key.
            value: Value to add.
            namespace: Logical namespace.

        Returns:
            Size of the set after addition.
        """
        async with self._lock:
            full_key = f"{namespace}:{key}"
            entry = self._store.get(full_key)
            current_set = set()
            if entry and not entry.is_expired and isinstance(entry.value, (set, list)):
                current_set = set(entry.value) if isinstance(entry.value, list) else entry.value
            current_set.add(value)
            self._store[full_key] = MemoryEntry(
                key=key, value=list(current_set), namespace=namespace
            )
            return len(current_set)

    def subscribe(self, topic: str, callback: Callable) -> None:
        """Subscribe to a notification topic.

        Args:
            topic: Topic string to subscribe to.
            callback: Async function to call on notification.
        """
        self._subscribers[topic].append(callback)

    async def _notify(self, topic: str, data: Any) -> None:
        """Notify subscribers of a topic.

        Args:
            topic: Topic that was triggered.
            data: Data payload for the notification.
        """
        for callback in self._subscribers.get(topic, []):
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(data)
                else:
                    callback(data)
            except Exception:
                pass

    def get_stats(self) -> dict[str, int]:
        """Get memory store statistics.

        Returns:
            Dictionary of stat counters.
        """
        return dict(self._stats)

    async def cleanup_expired(self) -> int:
        """Remove all expired entries.

        Returns:
            Number of entries removed.
        """
        async with self._lock:
            expired_keys = [
                k for k, v in self._store.items() if v.is_expired
            ]
            for key in expired_keys:
                del self._store[key]
            return len(expired_keys)

    async def clear(self, namespace: Optional[str] = None) -> int:
        """Clear all entries or entries in a specific namespace.

        Args:
            namespace: If specified, only clear this namespace.

        Returns:
            Number of entries cleared.
        """
        async with self._lock:
            if namespace is None:
                count = len(self._store)
                self._store.clear()
                return count
            prefix = f"{namespace}:"
            keys_to_delete = [k for k in self._store if k.startswith(prefix)]
            for key in keys_to_delete:
                del self._store[key]
            return len(keys_to_delete)
