# Security Hardening Guide

## Table of Contents

1. [Overview](#overview)
2. [Network Security](#network-security)
3. [Authentication & Authorization](#authentication--authorization)
4. [Data Protection](#data-protection)
5. [Secrets Management](#secrets-management)
6. [Monitoring & Auditing](#monitoring--auditing)
7. [Compliance](#compliance)
8. [Security Checklist](#security-checklist)
9. [Incident Response](#incident-response)

## Overview

This document provides comprehensive security guidelines for deploying and operating the IDS/IPS system in production environments.

### Security Principles

1. **Defense in Depth**: Multiple layers of security controls
2. **Least Privilege**: Minimal permissions for users and services
3. **Zero Trust**: Never trust, always verify
4. **Secure by Default**: Security built-in from the start
5. **Audit Everything**: Comprehensive logging and monitoring

## Network Security

### 1. Network Segmentation

```
┌─────────────────────────────────────────────────────┐
│              Public Internet                         │
└──────────────────┬──────────────────────────────────┘
                   │
┌──────────────────▼──────────────────────────────────┐
│          DMZ (Demilitarized Zone)                    │
│  - Web Application Firewall (WAF)                    │
│  - Load Balancer                                     │
│  - Frontend (Static Assets)                          │
└──────────────────┬──────────────────────────────────┘
                   │ Firewall Rules
┌──────────────────▼──────────────────────────────────┐
│          Application Tier (Private Subnet)           │
│  - Backend API (FastAPI)                             │
│  - Model Servers                                     │
│  - Celery Workers                                    │
└──────────────────┬──────────────────────────────────┘
                   │ Firewall Rules
┌──────────────────▼──────────────────────────────────┐
│          Data Tier (Private Subnet)                  │
│  - PostgreSQL Database                               │
│  - Redis Cache                                       │
│  - Elasticsearch                                     │
└─────────────────────────────────────────────────────┘
```

**Implementation:**

```bash
# Example firewall rules (iptables)
# Allow only necessary ports

# DMZ -> Application Tier (Backend API)
iptables -A FORWARD -s 10.0.1.0/24 -d 10.0.2.0/24 -p tcp --dport 8000 -j ACCEPT

# Application Tier -> Data Tier (PostgreSQL)
iptables -A FORWARD -s 10.0.2.0/24 -d 10.0.3.0/24 -p tcp --dport 5432 -j ACCEPT

# Block all other traffic between tiers
iptables -A FORWARD -s 10.0.1.0/24 -d 10.0.3.0/24 -j DROP
```

### 2. TLS/mTLS Configuration

**TLS 1.3 for Web Traffic:**

```yaml
# Nginx configuration
ssl_protocols TLSv1.3;
ssl_ciphers 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256';
ssl_prefer_server_ciphers on;
ssl_session_cache shared:SSL:10m;
ssl_session_timeout 10m;
ssl_stapling on;
ssl_stapling_verify on;
```

**mTLS for Sensor Communication:**

```python
# Python example with mTLS
import ssl
import socket

def create_mtls_context():
    """Create SSL context with mutual TLS"""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(
        certfile="/etc/ids/certs/server.crt",
        keyfile="/etc/ids/certs/server.key"
    )
    context.load_verify_locations(cafile="/etc/ids/certs/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context
```

**Certificate Generation:**

```bash
# Generate CA certificate
openssl req -new -x509 -days 3650 -keyout ca.key -out ca.crt \
    -subj "/CN=IDS-IPS-CA" -passout pass:strongpassword

# Generate server certificate
openssl genrsa -out server.key 4096
openssl req -new -key server.key -out server.csr \
    -subj "/CN=ids-server.example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out server.crt -days 365

# Generate client certificates for each sensor
for i in {1..100}; do
    openssl genrsa -out sensor_${i}.key 4096
    openssl req -new -key sensor_${i}.key -out sensor_${i}.csr \
        -subj "/CN=sensor-${i}"
    openssl x509 -req -in sensor_${i}.csr -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out sensor_${i}.crt -days 365
done
```

### 3. DDoS Protection

- **Rate Limiting**: Nginx limit_req module
- **CloudFlare** or **AWS Shield** for DDoS protection
- **Connection limits** at firewall level

```nginx
# Nginx rate limiting
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;

server {
    location /api/ {
        limit_req zone=api burst=20 nodelay;
        proxy_pass http://backend;
    }
}
```

## Authentication & Authorization

### 1. JWT-Based Authentication

**Implementation:**

```python
# src/api/middleware/auth.py
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext

SECRET_KEY = "your-secret-key-from-env"  # Load from environment
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def create_access_token(data: dict):
    """Create JWT access token"""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "type": "access"})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(token: str):
    """Verify and decode JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        return None
```

### 2. Role-Based Access Control (RBAC)

**Role Definitions:**

```python
from enum import Enum

class Role(str, Enum):
    ADMIN = "admin"          # Full system access
    ANALYST = "analyst"      # View alerts, trigger actions
    VIEWER = "viewer"        # Read-only access
    SENSOR = "sensor"        # Sensor-specific permissions

# Permission matrix
PERMISSIONS = {
    Role.ADMIN: ["*"],  # All permissions
    Role.ANALYST: [
        "alerts:read", "alerts:write", "alerts:delete",
        "models:read", "models:train",
        "policies:read", "policies:write",
        "sensors:read"
    ],
    Role.VIEWER: [
        "alerts:read", "models:read", "policies:read", "sensors:read"
    ],
    Role.SENSOR: [
        "alerts:write", "sensors:update"
    ]
}

def check_permission(user_role: Role, permission: str) -> bool:
    """Check if role has permission"""
    if "*" in PERMISSIONS.get(user_role, []):
        return True
    return permission in PERMISSIONS.get(user_role, [])
```

**FastAPI Dependency:**

```python
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

security = HTTPBearer()

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Get current authenticated user"""
    token = credentials.credentials
    payload = verify_token(token)
    
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials"
        )
    
    return payload

def require_permission(permission: str):
    """Decorator to require specific permission"""
    async def permission_checker(user = Depends(get_current_user)):
        if not check_permission(user["role"], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission}"
            )
        return user
    return permission_checker
```

### 3. SSO Integration (OIDC/SAML)

**OIDC Example (Auth0):**

```python
from authlib.integrations.starlette_client import OAuth

oauth = OAuth()
oauth.register(
    name='auth0',
    client_id='YOUR_CLIENT_ID',
    client_secret='YOUR_CLIENT_SECRET',
    server_metadata_url=f'https://{AUTH0_DOMAIN}/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid profile email'}
)

@app.route('/login')
async def login(request):
    redirect_uri = request.url_for('callback')
    return await oauth.auth0.authorize_redirect(request, redirect_uri)

@app.route('/callback')
async def callback(request):
    token = await oauth.auth0.authorize_access_token(request)
    user = await oauth.auth0.parse_id_token(request, token)
    # Create internal session
    return user
```

## Data Protection

### 1. Encryption at Rest

**Database Encryption:**

```yaml
# PostgreSQL with encryption
# postgresql.conf
ssl = on
ssl_cert_file = '/etc/ssl/certs/server.crt'
ssl_key_file = '/etc/ssl/private/server.key'

# Enable transparent data encryption (TDE)
# Use encrypted storage volumes (AWS EBS encryption, Azure Disk Encryption)
```

**File Encryption:**

```python
from cryptography.fernet import Fernet
import os

def encrypt_sensitive_data(data: bytes, key: bytes) -> bytes:
    """Encrypt sensitive data using Fernet (symmetric encryption)"""
    f = Fernet(key)
    encrypted = f.encrypt(data)
    return encrypted

def decrypt_sensitive_data(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt sensitive data"""
    f = Fernet(key)
    decrypted = f.decrypt(encrypted_data)
    return decrypted

# Generate and store key securely
key = Fernet.generate_key()
# Store in environment variable or secrets manager
os.environ['ENCRYPTION_KEY'] = key.decode()
```

### 2. PII Scrubbing

```python
import re
from typing import Dict, Any

def scrub_pii(data: Dict[str, Any]) -> Dict[str, Any]:
    """Remove or anonymize PII from data"""
    scrubbed = data.copy()
    
    # Anonymize IP addresses (keep first two octets)
    if 'src_ip' in scrubbed:
        scrubbed['src_ip'] = anonymize_ip(scrubbed['src_ip'])
    if 'dst_ip' in scrubbed:
        scrubbed['dst_ip'] = anonymize_ip(scrubbed['dst_ip'])
    
    # Remove email addresses
    if 'payload' in scrubbed:
        scrubbed['payload'] = re.sub(
            r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            '[EMAIL_REDACTED]',
            scrubbed['payload']
        )
    
    # Remove credit card numbers
    if 'payload' in scrubbed:
        scrubbed['payload'] = re.sub(
            r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b',
            '[CC_REDACTED]',
            scrubbed['payload']
        )
    
    return scrubbed

def anonymize_ip(ip: str) -> str:
    """Anonymize IP address (keep network, zero host)"""
    parts = ip.split('.')
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.0.0"
    return ip
```

### 3. Data Retention

```python
from datetime import datetime, timedelta

# Retention policies
RETENTION_POLICIES = {
    'alerts': timedelta(days=365),      # 1 year
    'raw_packets': timedelta(days=30),  # 30 days
    'audit_logs': timedelta(days=2555), # 7 years (compliance)
    'models': timedelta(days=180),      # 6 months
}

async def cleanup_old_data():
    """Periodic cleanup of old data"""
    for table, retention in RETENTION_POLICIES.items():
        cutoff_date = datetime.utcnow() - retention
        
        if table == 'alerts':
            await db.execute(
                "DELETE FROM alerts WHERE timestamp < :cutoff",
                {"cutoff": cutoff_date}
            )
        # Similar for other tables
```

## Secrets Management

### HashiCorp Vault Integration

```python
import hvac

def get_secret(secret_path: str) -> str:
    """Retrieve secret from Vault"""
    client = hvac.Client(url='https://vault.example.com:8200')
    client.auth.approle.login(
        role_id=os.environ['VAULT_ROLE_ID'],
        secret_id=os.environ['VAULT_SECRET_ID']
    )
    
    secret = client.secrets.kv.v2.read_secret_version(path=secret_path)
    return secret['data']['data']['value']

# Usage
DATABASE_PASSWORD = get_secret('ids-ips/database/password')
JWT_SECRET = get_secret('ids-ips/jwt/secret')
```

### AWS Secrets Manager

```python
import boto3

def get_aws_secret(secret_name: str) -> str:
    """Retrieve secret from AWS Secrets Manager"""
    client = boto3.client('secretsmanager', region_name='us-east-1')
    response = client.get_secret_value(SecretId=secret_name)
    return response['SecretString']
```

## Monitoring & Auditing

### 1. Audit Logging

```python
from datetime import datetime
import hashlib
import json

class AuditLogger:
    """Tamper-evident audit logger with hash chain"""
    
    def __init__(self):
        self.last_hash = "genesis"
    
    def log_action(
        self,
        user_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        details: dict,
        ip_address: str
    ):
        """Log an auditable action"""
        timestamp = datetime.utcnow().isoformat()
        
        log_entry = {
            "timestamp": timestamp,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
            "ip_address": ip_address,
            "previous_hash": self.last_hash
        }
        
        # Compute hash for tamper evidence
        log_str = json.dumps(log_entry, sort_keys=True)
        current_hash = hashlib.sha256(log_str.encode()).hexdigest()
        log_entry["hash"] = current_hash
        
        # Store in database
        self._store_audit_log(log_entry)
        
        self.last_hash = current_hash
        
    def verify_chain(self):
        """Verify integrity of audit log chain"""
        logs = self._get_all_logs()
        prev_hash = "genesis"
        
        for log in logs:
            # Verify hash
            log_copy = log.copy()
            stored_hash = log_copy.pop("hash")
            computed_hash = hashlib.sha256(
                json.dumps(log_copy, sort_keys=True).encode()
            ).hexdigest()
            
            if stored_hash != computed_hash:
                return False, f"Hash mismatch at {log['timestamp']}"
            
            if log["previous_hash"] != prev_hash:
                return False, f"Chain broken at {log['timestamp']}"
            
            prev_hash = stored_hash
        
        return True, "Audit log chain intact"
```

### 2. Security Event Monitoring

```python
# Detect suspicious activities
SECURITY_EVENTS = {
    'multiple_failed_logins': {
        'threshold': 5,
        'window': 300,  # 5 minutes
        'action': 'block_ip'
    },
    'privilege_escalation_attempt': {
        'action': 'alert_security_team'
    },
    'unusual_api_access': {
        'threshold': 1000,
        'window': 60,
        'action': 'rate_limit'
    }
}

async def monitor_security_events():
    """Monitor for security events"""
    # Check failed logins
    failed_logins = await get_failed_logins(window=300)
    for ip, count in failed_logins.items():
        if count >= 5:
            await block_ip(ip, duration=3600)
            await alert_security_team(
                event='multiple_failed_logins',
                ip=ip,
                count=count
            )
```

## Compliance

### GDPR Compliance

1. **Data Minimization**: Collect only necessary data
2. **Right to be Forgotten**: Implement data deletion
3. **Data Portability**: Export user data
4. **Consent Management**: Track user consent

```python
async def delete_user_data(user_id: str):
    """GDPR: Right to be forgotten"""
    # Delete from all tables
    await db.execute("DELETE FROM alerts WHERE user_id = :uid", {"uid": user_id})
    await db.execute("DELETE FROM audit_logs WHERE user_id = :uid", {"uid": user_id})
    await db.execute("DELETE FROM users WHERE id = :uid", {"uid": user_id})
    
    # Log deletion (anonymized)
    audit_logger.log_action(
        user_id="SYSTEM",
        action="user_data_deleted",
        resource_type="user",
        resource_id=hash(user_id),
        details={"reason": "gdpr_request"},
        ip_address="internal"
    )
```

### SOC 2 Controls

- **Access Controls**: RBAC, MFA
- **Encryption**: TLS, database encryption
- **Monitoring**: Audit logs, security alerts
- **Incident Response**: Documented procedures
- **Business Continuity**: Backups, disaster recovery

## Security Checklist

### Pre-Deployment

- [ ] Change all default passwords
- [ ] Generate unique secrets for each environment
- [ ] Enable database encryption
- [ ] Configure TLS 1.3 for all services
- [ ] Set up mTLS for sensor communication
- [ ] Configure firewall rules
- [ ] Enable audit logging
- [ ] Set up monitoring and alerting
- [ ] Run security scan (Trivy, Bandit)
- [ ] Review IAM policies (least privilege)
- [ ] Configure rate limiting
- [ ] Enable DDoS protection
- [ ] Set up backup and recovery
- [ ] Document incident response procedures

### Post-Deployment

- [ ] Monitor security alerts daily
- [ ] Review audit logs weekly
- [ ] Rotate secrets monthly
- [ ] Update certificates before expiry
- [ ] Patch vulnerabilities within SLA
- [ ] Conduct security audits quarterly
- [ ] Test disaster recovery annually
- [ ] Review access controls quarterly
- [ ] Update security documentation

## Incident Response

### 1. Detection

- Automated alerts from SIEM
- Anomaly detection
- User reports

### 2. Containment

```bash
# Isolate compromised sensor
kubectl cordon sensor-node-5
kubectl drain sensor-node-5 --ignore-daemonsets

# Block malicious IP
iptables -I INPUT -s <MALICIOUS_IP> -j DROP

# Revoke compromised credentials
vault token revoke <TOKEN_ID>
```

### 3. Investigation

- Collect forensic data
- Analyze audit logs
- Identify attack vector
- Determine impact

### 4. Recovery

- Restore from clean backups
- Patch vulnerabilities
- Reset compromised credentials
- Validate system integrity

### 5. Post-Incident

- Document lessons learned
- Update security controls
- Train team on new threats

---

**Last Updated**: November 13, 2025  
**Version**: 1.0  
**Owner**: Enterprise Security Team
