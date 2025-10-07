# RS256 JWT Authentication with JWKS

This document explains the RS256 JWT authentication system implemented in this service, including JWKS (JSON Web Key Set) functionality for public key distribution.

## Overview

The authentication service has been extended to support RS256 (RSA Signature with SHA-256) for JWT tokens, providing enhanced security over the previous HS256 implementation. Key features:

- **RS256 Cryptographic Signing**: Uses RSA private/public key pairs instead of shared secrets
- **JWKS Endpoint**: Provides public keys for other services to verify tokens
- **Key Management**: CLI tools for key generation, rotation, and management
- **Backward Compatibility**: Maintains support for HS256 if needed

## Key Concepts

### RS256 vs HS256

- **HS256**: Uses a shared secret (symmetric key) for both signing and verification
- **RS256**: Uses RSA key pairs (asymmetric) - private key for signing, public key for verification

### JWKS (JSON Web Key Set)

A standard format (RFC 7517) for sharing public keys that can be used to verify JWT tokens. Other services can fetch these keys to verify tokens without knowing the private signing key.

## Configuration

### Environment Variables

```bash
# JWT Algorithm (RS256 or HS256)
APP_JWT_ALGO=RS256

# RSA Key Paths (optional - auto-generated if not specified)
RSA_PRIVATE_KEY_PATH=/path/to/private_key.pem
RSA_PUBLIC_KEY_PATH=/path/to/public_key.pem

# Keys Directory
KEYS_DIRECTORY=keys

# JWKS Cache TTL (seconds)
JWKS_CACHE_TTL=3600

# Auto-generate keys if they don't exist
AUTO_GENERATE_KEYS=true
```

### Configuration Settings

The `core/config.py` has been updated with new RS256-specific settings:

```python
APP_ALGO: str = "RS256"  # Default to RS256
RSA_PRIVATE_KEY_PATH: str = ""  # Path to private key
RSA_PUBLIC_KEY_PATH: str = ""   # Path to public key
KEYS_DIRECTORY: str = "keys"    # Directory for key storage
JWKS_CACHE_TTL: int = 3600      # JWKS cache duration
AUTO_GENERATE_KEYS: bool = True # Auto-generate keys
```

## Key Management

### CLI Tool

Use the `key_cli.py` script for key management:

```bash
# Generate new RSA key pair
python key_cli.py generate [--key-size 2048]

# List all available keys
python key_cli.py list

# Show detailed key information
python key_cli.py info [--kid KEY_ID]

# Display JWKS
python key_cli.py jwks

# Rotate keys (generate new pair)
python key_cli.py rotate

# Clean up old keys
python key_cli.py clean [--keep 2]

# Test token generation
python key_cli.py test-token [--user-id USER_ID]
```

### Examples

```bash
# Generate a new 2048-bit RSA key pair
python key_cli.py generate --key-size 2048

# View current JWKS
python key_cli.py jwks

# Test the system with a sample token
python key_cli.py test-token --user-id test-user-123
```

## API Endpoints

### JWKS Endpoints

#### Standard JWKS Endpoint
```
GET /.well-known/jwks.json
```

Returns the standard JWKS format for public key distribution:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "7a59fa107be3b0a3",
      "n": "sFPPDfjePNq1TGg8TyAje...",
      "e": "AQAB"
    }
  ]
}
```

#### Alternative Endpoints
- `GET /jwks` - Same as above
- `GET /auth/jwks` - Same as above
- `GET /auth/public-keys` - Human-readable format with additional metadata

#### Public Keys Info Endpoint
```
GET /auth/public-keys
```

Returns detailed information about the service's public keys:

```json
{
  "service": "auth-service",
  "algorithm": "RS256",
  "issuer": "auth-service",
  "audience": "my-apis",
  "key_count": 1,
  "jwks": { "keys": [...] },
  "usage": {
    "description": "Use these public keys to verify JWT tokens issued by this service",
    "standard_endpoint": "/.well-known/jwks.json",
    "verification_algorithm": "RS256"
  }
}
```

## Token Format

### JWT Header

RS256 tokens include a `kid` (Key ID) in the header:

```json
{
  "alg": "RS256",
  "kid": "7a59fa107be3b0a3",
  "typ": "JWT"
}
```

### JWT Payload

Standard payload format remains the same:

```json
{
  "sub": "user-123",
  "roles": ["admin", "user"],
  "tenant_id": "tenant-A",
  "iat": 1759379254,
  "exp": 1759380154,
  "iss": "auth-service",
  "aud": "my-apis"
}
```

## For Other Services (Token Verification)

### Steps to Verify Tokens

1. **Fetch JWKS**: Get public keys from `/.well-known/jwks.json`
2. **Extract kid**: Get the Key ID from the JWT header
3. **Find Key**: Locate the matching public key in JWKS
4. **Verify**: Use the public key to verify the token signature

### Example Verification Code (Python)

```python
import httpx
from jose import jwt, jwk

async def verify_token(token: str, jwks_url: str):
    # Get JWKS
    async with httpx.AsyncClient() as client:
        resp = await client.get(jwks_url)
        jwks = resp.json()
    
    # Extract kid from token header
    header = jwt.get_unverified_header(token)
    kid = header.get('kid')
    
    # Find matching key
    for key_data in jwks['keys']:
        if key_data.get('kid') == kid:
            # Construct RSA key
            rsa_key = jwk.construct(key_data)
            
            # Verify token
            return jwt.decode(
                token,
                rsa_key,
                algorithms=['RS256'],
                audience='my-apis',
                issuer='auth-service'
            )
    
    raise ValueError("Key not found")
```

### Example Usage in Microservices

```python
# Service configuration
JWKS_URL = "https://auth-service/.well-known/jwks.json"
EXPECTED_AUDIENCE = "my-apis"
EXPECTED_ISSUER = "auth-service"

# Middleware for token verification
async def verify_request_token(request):
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        raise HTTPException(401, "Missing token")
    
    token = auth_header[7:]  # Remove 'Bearer '
    
    try:
        claims = await verify_token(token, JWKS_URL)
        request.state.user = claims
    except Exception:
        raise HTTPException(401, "Invalid token")
```

## Security Considerations

### Key Management

1. **Private Key Security**: Private keys should be stored securely with restricted file permissions (600)
2. **Key Rotation**: Regularly rotate keys using the CLI tool
3. **Key Storage**: Consider using a secure key management system in production
4. **Backup**: Backup your private keys securely

### Best Practices

1. **JWKS Caching**: Cache JWKS responses for performance (with appropriate TTL)
2. **Key ID Validation**: Always validate the `kid` in token headers
3. **Audience/Issuer Validation**: Verify `aud` and `iss` claims
4. **Expiration Checks**: Always validate token expiration times
5. **Error Handling**: Implement proper error handling for key mismatches

## Migration from HS256

To migrate from HS256 to RS256:

1. **Generate RS256 keys**: Use `python key_cli.py generate`
2. **Update configuration**: Set `APP_JWT_ALGO=RS256`
3. **Update other services**: Point them to the JWKS endpoint
4. **Gradual rollout**: Consider supporting both algorithms during transition
5. **Monitor**: Ensure all services can verify RS256 tokens

## Troubleshooting

### Common Issues

1. **Key not found**: Check if JWKS endpoint is accessible and keys exist
2. **Token verification fails**: Verify audience, issuer, and expiration
3. **Missing kid**: Ensure tokens are generated with the latest code
4. **Permission errors**: Check file permissions on private key files

### Debug Commands

```bash
# Check current key status
python key_cli.py list

# Test token generation
python key_cli.py test-token

# View JWKS
python key_cli.py jwks

# Test API endpoints
curl http://localhost:8001/.well-known/jwks.json
curl http://localhost:8001/auth/public-keys
```

## Architecture

### Components

1. **RSA Key Manager** (`core/key_manager.py`): Handles RSA key operations
2. **JWKS Service** (`core/jwks_service.py`): Manages JWKS generation and caching
3. **Security Module** (`core/security.py`): JWT token creation and verification
4. **Token Service** (`authentication/service/token_service.py`): High-level token operations
5. **API Endpoints** (`authentication/api/jwks.py`): JWKS HTTP endpoints
6. **CLI Tool** (`key_cli.py`): Key management utilities

### Flow Diagram

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Auth Service  │    │  Other Services  │    │   Client App    │
├─────────────────┤    ├──────────────────┤    ├─────────────────┤
│                 │    │                  │    │                 │
│ 1. Generate     │    │ 3. Fetch JWKS    │    │ 5. Send token   │
│    RS256 token  │◄───┤    from endpoint │◄───┤    in requests  │
│                 │    │                  │    │                 │
│ 2. Expose JWKS  │────┤ 4. Verify token  │    │                 │
│    at endpoint  │    │    using public  │    │                 │
│                 │    │    key from JWKS │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

This implementation provides a robust, scalable authentication system that follows industry standards for JWT token security and public key distribution.