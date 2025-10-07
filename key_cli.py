#!/usr/bin/env python3
"""
Key Management CLI

Command-line utility for managing RSA keys used in RS256 JWT authentication.
This tool provides functionality for key generation, rotation, and inspection.

Usage:
    python key_cli.py generate [--key-size SIZE]
    python key_cli.py list
    python key_cli.py info [--kid KID]
    python key_cli.py jwks
    python key_cli.py rotate
    python key_cli.py clean [--keep N]
    python key_cli.py test-token [--user-id ID]
"""

import argparse
import sys
import os
import json
from pathlib import Path

# Add the project root to Python path so we can import our modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.key_manager import key_manager
from core.config import Settings
from core import security

settings = Settings()


def cmd_generate(args):
    """Generate a new RSA key pair."""
    print(f"Generating new RSA key pair with size: {args.key_size}")
    
    try:
        result = key_manager.generate_key_pair(key_size=args.key_size)
        
        print("✅ Key pair generated successfully!")
        print(f"Private key: {result['private_key_path']}")
        print(f"Public key: {result['public_key_path']}")
        print(f"Key ID (kid): {result['kid']}")
        
        # Test the keys
        print("\n🔍 Testing key pair...")
        key_manager.load_private_key(result['private_key_path'])
        key_manager.load_public_key(result['public_key_path'])
        print("✅ Key pair validation successful!")
        
    except Exception as e:
        print(f"❌ Error generating key pair: {e}")
        sys.exit(1)


def cmd_list(args):
    """List all available key pairs."""
    print("📋 Available RSA Key Pairs:")
    print("-" * 50)
    
    key_dir = Path(settings.KEYS_DIRECTORY)
    
    if not key_dir.exists():
        print("No keys directory found.")
        return
    
    private_keys = list(key_dir.glob("private_key_*.pem"))
    public_keys = list(key_dir.glob("public_key_*.pem"))
    
    if not private_keys and not public_keys:
        print("No keys found.")
        return
    
    # Group keys by kid
    keys_by_kid = {}
    
    for private_key in private_keys:
        kid = private_key.name.replace("private_key_", "").replace(".pem", "")
        keys_by_kid[kid] = keys_by_kid.get(kid, {})
        keys_by_kid[kid]["private"] = private_key
    
    for public_key in public_keys:
        kid = public_key.name.replace("public_key_", "").replace(".pem", "")
        keys_by_kid[kid] = keys_by_kid.get(kid, {})
        keys_by_kid[kid]["public"] = public_key
    
    current_kid = key_manager.get_current_kid()
    
    for kid, key_files in keys_by_kid.items():
        status = "🟢 CURRENT" if kid == current_kid else "🔵"
        print(f"{status} Key ID: {kid}")
        
        if "private" in key_files:
            print(f"  Private: {key_files['private']}")
        if "public" in key_files:
            print(f"  Public:  {key_files['public']}")
        
        # Check if both keys exist
        if "private" in key_files and "public" in key_files:
            print("  Status:  ✅ Complete key pair")
        else:
            print("  Status:  ⚠️  Incomplete key pair")
        
        print()


def cmd_info(args):
    """Show detailed information about a specific key or current key."""
    try:
        if args.kid:
            kid = args.kid
            private_key_path = Path(settings.KEYS_DIRECTORY) / f"private_key_{kid}.pem"
            public_key_path = Path(settings.KEYS_DIRECTORY) / f"public_key_{kid}.pem"
        else:
            # Use current key
            kid = key_manager.get_current_kid()
            private_key_path = key_manager._find_latest_private_key()
            public_key_path = key_manager._find_latest_public_key()
        
        if not kid:
            print("❌ No current key found. Generate a key first.")
            sys.exit(1)
        
        print(f"🔍 Key Information: {kid}")
        print("-" * 50)
        print(f"Key ID (kid): {kid}")
        print(f"Algorithm: RS256")
        print(f"Private key: {private_key_path}")
        print(f"Public key: {public_key_path}")
        
        # Load and display JWK
        if public_key_path and os.path.exists(public_key_path):
            public_key = key_manager.load_public_key(str(public_key_path))
            jwk_data = key_manager.create_jwk(public_key)
            
            print(f"\n📋 JWK (JSON Web Key):")
            print(json.dumps(jwk_data, indent=2))
        
        # Test token generation if private key exists
        if private_key_path and os.path.exists(private_key_path):
            print(f"\n🔐 Test Token Generation:")
            try:
                test_token = security.create_access_token(
                    sub="test-user",
                    roles=["admin"],
                    tenant_id="test-tenant"
                )
                print("✅ Token generation successful!")
                print(f"Sample token (first 50 chars): {test_token[:50]}...")
            except Exception as e:
                print(f"❌ Token generation failed: {e}")
        
    except Exception as e:
        print(f"❌ Error getting key info: {e}")
        sys.exit(1)


def cmd_jwks(args):
    """Display the current JWKS."""
    try:
        print("🔑 Current JWKS (JSON Web Key Set):")
        print("-" * 50)
        
        jwks = key_manager.create_jwks()
        print(json.dumps(jwks, indent=2))
        
        print(f"\n📊 Summary:")
        print(f"Total keys: {len(jwks.get('keys', []))}")
        print(f"Algorithm: RS256")
        print(f"Standard endpoint: /.well-known/jwks.json")
        
    except Exception as e:
        print(f"❌ Error generating JWKS: {e}")
        sys.exit(1)


def cmd_rotate(args):
    """Rotate keys by generating a new key pair."""
    print("🔄 Rotating keys...")
    
    # Show current key
    current_kid = key_manager.get_current_kid()
    if current_kid:
        print(f"Current key: {current_kid}")
    
    # Generate new key
    try:
        result = key_manager.generate_key_pair()
        print(f"✅ New key generated: {result['kid']}")
        print(f"Private key: {result['private_key_path']}")
        print(f"Public key: {result['public_key_path']}")
        
        print("\n⚠️  Key rotation complete!")
        print("📝 Next steps:")
        print("1. Update your application configuration to use the new key")
        print("2. Wait for token TTL to expire for old tokens")
        print("3. Clean up old keys using 'clean' command")
        
    except Exception as e:
        print(f"❌ Error rotating keys: {e}")
        sys.exit(1)


def cmd_clean(args):
    """Clean up old key files, keeping the N most recent."""
    print(f"🧹 Cleaning up old keys (keeping {args.keep} most recent)...")
    
    key_dir = Path(settings.KEYS_DIRECTORY)
    
    if not key_dir.exists():
        print("No keys directory found.")
        return
    
    # Get all key files sorted by creation time
    private_keys = sorted(key_dir.glob("private_key_*.pem"), key=os.path.getctime, reverse=True)
    public_keys = sorted(key_dir.glob("public_key_*.pem"), key=os.path.getctime, reverse=True)
    
    # Keep only the N most recent
    old_private_keys = private_keys[args.keep:]
    old_public_keys = public_keys[args.keep:]
    
    deleted_count = 0
    
    for key_file in old_private_keys + old_public_keys:
        try:
            print(f"Deleting: {key_file}")
            key_file.unlink()
            deleted_count += 1
        except Exception as e:
            print(f"❌ Error deleting {key_file}: {e}")
    
    print(f"✅ Cleaned up {deleted_count} old key files")


def cmd_test_token(args):
    """Generate and validate a test token."""
    print("🧪 Testing token generation and validation...")
    
    try:
        # Ensure keys are initialized
        key_manager.initialize_keys()
        
        # Generate test token
        user_id = args.user_id
        test_token = security.create_access_token(
            sub=user_id,
            roles=["admin", "user"],
            tenant_id="test-tenant"
        )
        
        print(f"✅ Token generated for user: {user_id}")
        print(f"Token (first 100 chars): {test_token[:100]}...")
        
        # Validate token
        claims = security.decode_token(test_token)
        
        print(f"\n🔍 Token validation successful!")
        print(f"Claims:")
        for key, value in claims.items():
            print(f"  {key}: {value}")
        
        # Show JWK that can be used to verify this token
        kid = security.get_current_kid()
        if kid:
            print(f"\n🔑 This token can be verified using key: {kid}")
            print("Use the JWKS endpoint to get the public key for verification.")
    
    except Exception as e:
        print(f"❌ Token test failed: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="RSA Key Management CLI for RS256 JWT Authentication",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python key_cli.py generate --key-size 2048
  python key_cli.py list
  python key_cli.py info
  python key_cli.py jwks
  python key_cli.py rotate
  python key_cli.py clean --keep 2
  python key_cli.py test-token --user-id test-user-123
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Generate command
    parser_generate = subparsers.add_parser('generate', help='Generate new RSA key pair')
    parser_generate.add_argument('--key-size', type=int, default=2048, 
                               help='RSA key size in bits (default: 2048)')
    parser_generate.set_defaults(func=cmd_generate)
    
    # List command
    parser_list = subparsers.add_parser('list', help='List all available key pairs')
    parser_list.set_defaults(func=cmd_list)
    
    # Info command
    parser_info = subparsers.add_parser('info', help='Show detailed key information')
    parser_info.add_argument('--kid', type=str, help='Specific key ID to inspect')
    parser_info.set_defaults(func=cmd_info)
    
    # JWKS command
    parser_jwks = subparsers.add_parser('jwks', help='Display current JWKS')
    parser_jwks.set_defaults(func=cmd_jwks)
    
    # Rotate command
    parser_rotate = subparsers.add_parser('rotate', help='Rotate keys (generate new pair)')
    parser_rotate.set_defaults(func=cmd_rotate)
    
    # Clean command
    parser_clean = subparsers.add_parser('clean', help='Clean up old key files')
    parser_clean.add_argument('--keep', type=int, default=2, 
                            help='Number of most recent keys to keep (default: 2)')
    parser_clean.set_defaults(func=cmd_clean)
    
    # Test token command
    parser_test = subparsers.add_parser('test-token', help='Generate and validate test token')
    parser_test.add_argument('--user-id', type=str, default='test-user', 
                           help='User ID for test token (default: test-user)')
    parser_test.set_defaults(func=cmd_test_token)
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    # Print header
    print("🔐 RSA Key Management CLI")
    print("=" * 50)
    
    # Execute command
    args.func(args)


if __name__ == "__main__":
    main()