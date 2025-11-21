"""Configuration dataclasses for RFC2317 DDNS proxy"""

from dataclasses import dataclass, field
from dataclasses_json import dataclass_json, config as field_config
from typing import List
import dns.tsigkeyring

@dataclass_json
@dataclass
class RewriteRule:
    """Represents a single RFC 2317 delegated range"""
    host_start: int = field(metadata=field_config(field_name="host-start"))
    host_end: int = field(metadata=field_config(field_name="host-end"))
    delegated_zone_name: str = field(metadata=field_config(field_name="delegated-zone-name"))


@dataclass_json
@dataclass
class Zone:
    """Represents a zone with its RFC 2317 delegated ranges"""
    zone_name: str = field(metadata=field_config(field_name="name"))
    rewrite_rules: List[RewriteRule] = field(metadata=field_config(field_name="rewrite-rules"))


@dataclass_json
@dataclass
class Upstream:
    """Upstream DNS server configuration"""
    ip_address: str = field(metadata=field_config(field_name="ip-address"))
    port: int


@dataclass_json
@dataclass
class TsigKey:
    """TSIG authentication configuration"""
    name: str
    secret: str
    algorithm: str


@dataclass_json
@dataclass
class Config:
    """Root configuration class"""
    ip_address: str = field(metadata=field_config(field_name="ip-address"))
    port: int
    upstream: Upstream
    tsig_keys: List[TsigKey] = field(metadata=field_config(field_name="tsig-keys"))
    zones: List[Zone] = field(metadata=field_config(field_name="zones"))
    
    def create_keyring(self) -> dns.tsigkeyring.Key:
        """Create TSIG keyring from configuration"""
        keys = {tsig.name: tsig.secret for tsig in self.tsig_keys}
        return dns.tsigkeyring.from_text(keys)
    
    @staticmethod
    def load(config_path: str = "config.json") -> "Config":
        """Load configuration from JSON file"""
        import sys
        
        try:
            with open(config_path, 'r') as f:
                json_str = f.read()
        except FileNotFoundError:
            print(f"Error: Configuration file '{config_path}' not found", file=sys.stderr)
            sys.exit(1)
        
        try:
            # Automatically deserialize JSON to dataclasses
            return Config.from_json(json_str)
        except Exception as e:
            print(f"Error: Failed to parse configuration file: {e}", file=sys.stderr)
            sys.exit(1)
