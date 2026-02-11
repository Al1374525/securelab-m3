#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Configuration Settings
Created for security research and educational purposes only.

This module provides centralized configuration management with
security-first design and environment-based configuration support.
"""

import os
import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field


@dataclass
class SecurityConfig:
    """Security-related configuration settings."""
    
    # Input validation settings
    max_payload_length: int = 10000
    max_url_length: int = 2048
    max_parameter_count: int = 100
    
    # Rate limiting and timeouts
    default_timeout: int = 30
    max_timeout: int = 300
    rate_limit_delay: float = 1.0
    max_concurrent_requests: int = 10
    
    # Allowed protocols and schemes
    allowed_protocols: List[str] = field(default_factory=lambda: ['http', 'https'])
    allowed_ports: List[int] = field(default_factory=lambda: [80, 443, 8000, 8080, 8443])
    
    # Blocked/dangerous patterns
    blocked_patterns: List[str] = field(default_factory=lambda: [
        r'javascript:',
        r'data:',
        r'vbscript:',
        r'file://',
        r'ftp://',
        r'gopher://'
    ])
    
    # Safe execution settings
    enable_sandboxing: bool = True
    log_all_requests: bool = True
    sanitize_outputs: bool = True


@dataclass  
class LoggingConfig:
    """Logging configuration settings."""
    
    # Log levels
    default_level: str = 'INFO'
    console_level: str = 'INFO'
    file_level: str = 'DEBUG'
    
    # Log file settings
    log_directory: str = 'logs'
    log_file_pattern: str = 'securelab_{date}.log'
    max_log_size: int = 10 * 1024 * 1024  # 10MB
    backup_count: int = 5
    
    # Log format
    console_format: str = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    file_format: str = '%(asctime)s - %(name)s - %(levelname)s - %(filename)s:%(lineno)d - %(message)s'
    date_format: str = '%Y-%m-%d %H:%M:%S'
    
    # Security logging
    log_sensitive_data: bool = False
    redact_patterns: List[str] = field(default_factory=lambda: [
        'password', 'secret', 'token', 'key', 'auth'
    ])


@dataclass
class ExploitConfig:
    """Exploit execution configuration settings."""
    
    # Default exploit settings
    default_max_attempts: int = 10
    default_delay_time: float = 1.0
    default_user_agent: str = 'SecureLab-M3/1.0 (Security Research)'
    
    # Payload configuration
    payload_directory: str = 'payloads'
    custom_payload_directory: str = 'payloads/custom'
    enable_payload_encoding: bool = True
    
    # Result configuration
    save_evidence: bool = True
    evidence_directory: str = 'evidence'
    max_evidence_size: int = 5 * 1024 * 1024  # 5MB
    
    # Web exploit specific settings
    follow_redirects: bool = True
    verify_ssl: bool = False  # For testing against self-signed certs
    max_redirects: int = 5
    cookie_jar_enabled: bool = True
    
    # Network exploit specific settings
    connection_pool_size: int = 10
    socket_timeout: int = 30
    
    # Reporting settings
    generate_reports: bool = True
    report_directory: str = 'reports/generated'
    report_formats: List[str] = field(default_factory=lambda: ['html', 'json'])


@dataclass
class DatabaseConfig:
    """Database configuration for storing results."""
    
    # Database settings
    db_type: str = 'sqlite'  # sqlite, postgresql, mysql
    db_host: str = 'localhost'
    db_port: int = 5432
    db_name: str = 'securelab_m3'
    db_user: str = 'securelab'
    db_password: str = ''
    
    # SQLite specific
    sqlite_file: str = 'securelab_m3.db'
    
    # Connection pool settings
    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout: int = 30
    
    # Security settings
    encrypt_sensitive_data: bool = True
    auto_backup: bool = True
    backup_directory: str = 'backups'


class SecureLabConfig:
    """
    Main configuration class for SecureLab Milestone 3.
    
    Provides centralized configuration management with environment
    variable support and secure defaults.
    """
    
    def __init__(self, config_file: Optional[str] = None, environment: str = None):
        """
        Initialize configuration.
        
        Args:
            config_file (str, optional): Path to configuration file
            environment (str, optional): Environment name (dev/test/prod)
        """
        self.environment = environment or os.getenv('SECURELAB_ENV', 'development')
        self.config_file = config_file
        self.base_directory = Path(__file__).parent.parent
        
        # Initialize configuration sections
        self.security = SecurityConfig()
        self.logging = LoggingConfig()
        self.exploits = ExploitConfig()
        self.database = DatabaseConfig()
        
        # Load configuration
        self._load_configuration()
        
        # Validate configuration
        self._validate_configuration()
        
        # Setup directories
        self._setup_directories()
    
    def _load_configuration(self):
        """Load configuration from environment variables and config files."""
        
        # Load from environment variables
        self._load_from_environment()
        
        # Load from config file if provided
        if self.config_file and Path(self.config_file).exists():
            self._load_from_file(self.config_file)
        
        # Load environment-specific config
        env_config_file = self.base_directory / 'config' / f'{self.environment}.json'
        if env_config_file.exists():
            self._load_from_file(str(env_config_file))
    
    def _load_from_environment(self):
        """Load configuration from environment variables."""
        
        # Security settings
        if os.getenv('SECURELAB_MAX_TIMEOUT'):
            self.security.max_timeout = int(os.getenv('SECURELAB_MAX_TIMEOUT'))
        
        if os.getenv('SECURELAB_RATE_LIMIT_DELAY'):
            self.security.rate_limit_delay = float(os.getenv('SECURELAB_RATE_LIMIT_DELAY'))
        
        if os.getenv('SECURELAB_ENABLE_SANDBOXING'):
            self.security.enable_sandboxing = os.getenv('SECURELAB_ENABLE_SANDBOXING').lower() == 'true'
        
        # Logging settings
        if os.getenv('SECURELAB_LOG_LEVEL'):
            self.logging.default_level = os.getenv('SECURELAB_LOG_LEVEL').upper()
            
        if os.getenv('SECURELAB_LOG_DIRECTORY'):
            self.logging.log_directory = os.getenv('SECURELAB_LOG_DIRECTORY')
        
        # Database settings
        if os.getenv('SECURELAB_DB_TYPE'):
            self.database.db_type = os.getenv('SECURELAB_DB_TYPE')
            
        if os.getenv('SECURELAB_DB_HOST'):
            self.database.db_host = os.getenv('SECURELAB_DB_HOST')
            
        if os.getenv('SECURELAB_DB_PORT'):
            self.database.db_port = int(os.getenv('SECURELAB_DB_PORT'))
            
        if os.getenv('SECURELAB_DB_NAME'):
            self.database.db_name = os.getenv('SECURELAB_DB_NAME')
            
        if os.getenv('SECURELAB_DB_USER'):
            self.database.db_user = os.getenv('SECURELAB_DB_USER')
            
        if os.getenv('SECURELAB_DB_PASSWORD'):
            self.database.db_password = os.getenv('SECURELAB_DB_PASSWORD')
    
    def _load_from_file(self, config_file: str):
        """
        Load configuration from JSON file.
        
        Args:
            config_file (str): Path to configuration file
        """
        try:
            with open(config_file, 'r') as f:
                config_data = json.load(f)
            
            # Update security config
            if 'security' in config_data:
                sec_config = config_data['security']
                for key, value in sec_config.items():
                    if hasattr(self.security, key):
                        setattr(self.security, key, value)
            
            # Update logging config
            if 'logging' in config_data:
                log_config = config_data['logging']
                for key, value in log_config.items():
                    if hasattr(self.logging, key):
                        setattr(self.logging, key, value)
            
            # Update exploits config
            if 'exploits' in config_data:
                exp_config = config_data['exploits']
                for key, value in exp_config.items():
                    if hasattr(self.exploits, key):
                        setattr(self.exploits, key, value)
            
            # Update database config
            if 'database' in config_data:
                db_config = config_data['database']
                for key, value in db_config.items():
                    if hasattr(self.database, key):
                        setattr(self.database, key, value)
                        
        except Exception as e:
            logging.warning(f"Failed to load configuration file {config_file}: {e}")
    
    def _validate_configuration(self):
        """Validate configuration settings for security and consistency."""
        
        # Validate security settings
        if self.security.max_timeout > 600:  # 10 minutes max
            raise ValueError("max_timeout cannot exceed 600 seconds")
        
        if self.security.default_timeout > self.security.max_timeout:
            raise ValueError("default_timeout cannot exceed max_timeout")
        
        if self.security.rate_limit_delay < 0:
            raise ValueError("rate_limit_delay cannot be negative")
        
        if self.security.max_concurrent_requests < 1:
            raise ValueError("max_concurrent_requests must be at least 1")
        
        # Validate logging settings
        valid_log_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        if self.logging.default_level not in valid_log_levels:
            raise ValueError(f"Invalid log level: {self.logging.default_level}")
        
        if self.logging.console_level not in valid_log_levels:
            raise ValueError(f"Invalid console log level: {self.logging.console_level}")
        
        if self.logging.file_level not in valid_log_levels:
            raise ValueError(f"Invalid file log level: {self.logging.file_level}")
        
        # Validate database settings
        valid_db_types = ['sqlite', 'postgresql', 'mysql']
        if self.database.db_type not in valid_db_types:
            raise ValueError(f"Invalid database type: {self.database.db_type}")
        
        if self.database.pool_size < 1:
            raise ValueError("Database pool_size must be at least 1")
    
    def _setup_directories(self):
        """Create necessary directories if they don't exist."""
        directories = [
            self.logging.log_directory,
            self.exploits.payload_directory,
            self.exploits.custom_payload_directory,
            self.exploits.evidence_directory,
            self.exploits.report_directory,
            self.database.backup_directory,
            'config/target_configs'
        ]
        
        for directory in directories:
            dir_path = self.base_directory / directory
            dir_path.mkdir(parents=True, exist_ok=True)
    
    def get_target_config_path(self, target_type: str) -> Path:
        """
        Get path to target configuration file.
        
        Args:
            target_type (str): Type of target (web/network/system)
            
        Returns:
            Path: Path to target configuration file
        """
        return self.base_directory / 'config' / 'target_configs' / f'{target_type}_targets.json'
    
    def get_log_file_path(self) -> Path:
        """
        Get current log file path.
        
        Returns:
            Path: Path to current log file
        """
        from datetime import datetime
        date_str = datetime.now().strftime('%Y-%m-%d')
        filename = self.logging.log_file_pattern.format(date=date_str)
        return self.base_directory / self.logging.log_directory / filename
    
    def get_database_url(self) -> str:
        """
        Get database connection URL.
        
        Returns:
            str: Database connection URL
        """
        if self.database.db_type == 'sqlite':
            db_path = self.base_directory / self.database.sqlite_file
            return f'sqlite:///{db_path}'
        elif self.database.db_type == 'postgresql':
            return (f'postgresql://{self.database.db_user}:{self.database.db_password}'
                   f'@{self.database.db_host}:{self.database.db_port}/{self.database.db_name}')
        elif self.database.db_type == 'mysql':
            return (f'mysql://{self.database.db_user}:{self.database.db_password}'
                   f'@{self.database.db_host}:{self.database.db_port}/{self.database.db_name}')
        else:
            raise ValueError(f"Unsupported database type: {self.database.db_type}")
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert configuration to dictionary.
        
        Returns:
            dict: Configuration as dictionary
        """
        return {
            'environment': self.environment,
            'security': {
                'max_payload_length': self.security.max_payload_length,
                'max_url_length': self.security.max_url_length,
                'max_parameter_count': self.security.max_parameter_count,
                'default_timeout': self.security.default_timeout,
                'max_timeout': self.security.max_timeout,
                'rate_limit_delay': self.security.rate_limit_delay,
                'max_concurrent_requests': self.security.max_concurrent_requests,
                'allowed_protocols': self.security.allowed_protocols,
                'allowed_ports': self.security.allowed_ports,
                'blocked_patterns': self.security.blocked_patterns,
                'enable_sandboxing': self.security.enable_sandboxing,
                'log_all_requests': self.security.log_all_requests,
                'sanitize_outputs': self.security.sanitize_outputs
            },
            'logging': {
                'default_level': self.logging.default_level,
                'console_level': self.logging.console_level,
                'file_level': self.logging.file_level,
                'log_directory': self.logging.log_directory,
                'log_file_pattern': self.logging.log_file_pattern,
                'max_log_size': self.logging.max_log_size,
                'backup_count': self.logging.backup_count,
                'console_format': self.logging.console_format,
                'file_format': self.logging.file_format,
                'date_format': self.logging.date_format,
                'log_sensitive_data': self.logging.log_sensitive_data,
                'redact_patterns': self.logging.redact_patterns
            },
            'exploits': {
                'default_max_attempts': self.exploits.default_max_attempts,
                'default_delay_time': self.exploits.default_delay_time,
                'default_user_agent': self.exploits.default_user_agent,
                'payload_directory': self.exploits.payload_directory,
                'custom_payload_directory': self.exploits.custom_payload_directory,
                'enable_payload_encoding': self.exploits.enable_payload_encoding,
                'save_evidence': self.exploits.save_evidence,
                'evidence_directory': self.exploits.evidence_directory,
                'max_evidence_size': self.exploits.max_evidence_size,
                'follow_redirects': self.exploits.follow_redirects,
                'verify_ssl': self.exploits.verify_ssl,
                'max_redirects': self.exploits.max_redirects,
                'cookie_jar_enabled': self.exploits.cookie_jar_enabled,
                'connection_pool_size': self.exploits.connection_pool_size,
                'socket_timeout': self.exploits.socket_timeout,
                'generate_reports': self.exploits.generate_reports,
                'report_directory': self.exploits.report_directory,
                'report_formats': self.exploits.report_formats
            },
            'database': {
                'db_type': self.database.db_type,
                'db_host': self.database.db_host,
                'db_port': self.database.db_port,
                'db_name': self.database.db_name,
                'db_user': self.database.db_user,
                'sqlite_file': self.database.sqlite_file,
                'pool_size': self.database.pool_size,
                'max_overflow': self.database.max_overflow,
                'pool_timeout': self.database.pool_timeout,
                'encrypt_sensitive_data': self.database.encrypt_sensitive_data,
                'auto_backup': self.database.auto_backup,
                'backup_directory': self.database.backup_directory
            }
        }
    
    def save_config(self, filepath: Optional[str] = None):
        """
        Save current configuration to file.
        
        Args:
            filepath (str, optional): Path to save configuration file
        """
        if filepath is None:
            filepath = self.base_directory / 'config' / f'{self.environment}_config.json'
        
        config_dict = self.to_dict()
        
        with open(filepath, 'w') as f:
            json.dump(config_dict, f, indent=2)


# Global configuration instance
# This will be initialized when the module is imported
config = None


def get_config(config_file: Optional[str] = None, 
               environment: Optional[str] = None) -> SecureLabConfig:
    """
    Get the global configuration instance.
    
    Args:
        config_file (str, optional): Path to configuration file
        environment (str, optional): Environment name
        
    Returns:
        SecureLabConfig: Configuration instance
    """
    global config
    
    if config is None:
        config = SecureLabConfig(config_file=config_file, environment=environment)
    
    return config


def reload_config(config_file: Optional[str] = None, 
                  environment: Optional[str] = None) -> SecureLabConfig:
    """
    Reload the global configuration instance.
    
    Args:
        config_file (str, optional): Path to configuration file
        environment (str, optional): Environment name
        
    Returns:
        SecureLabConfig: New configuration instance
    """
    global config
    config = SecureLabConfig(config_file=config_file, environment=environment)
    return config


# Initialize default configuration when module is imported
if 'PYTEST_CURRENT_TEST' not in os.environ:  # Don't auto-init during tests
    config = get_config()