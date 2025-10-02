#!/usr/bin/env python3
"""
Firebase Authentication Helper for Manual Testing

This script helps you obtain Firebase JWT tokens manually to test your API endpoints
without a frontend. You can use it to authenticate with Firebase and get the tokens
needed for your verify_firebase_token endpoint.
"""

import requests
import json
import sys
from typing import Dict, Any

class FirebaseAuth:
    def __init__(self, api_key: str, project_id: str = "AMAZON-CLONE"):
        self.api_key = api_key
        self.project_id = project_id
        self.auth_url = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={api_key}"
        self.refresh_url = f"https://securetoken.googleapis.com/v1/token?key={api_key}"
    
    def sign_in_with_email_password(self, email: str, password: str) -> Dict[str, Any]:
        """
        Sign in with email and password to get Firebase tokens
        """
        payload = {
            "email": email,
            "password": password,
            "returnSecureToken": True
        }
        
        try:
            response = requests.post(self.auth_url, json=payload)
            response.raise_for_status()
            
            data = response.json()
            return {
                "success": True,
                "id_token": data["idToken"],
                "refresh_token": data["refreshToken"],
                "user_id": data["localId"],
                "email": data["email"],
                "expires_in": data["expiresIn"]
            }
        except requests.exceptions.RequestException as e:
            return {
                "success": False,
                "error": f"Authentication failed: {str(e)}",
                "response": response.json() if response.content else None
            }
    
    def refresh_id_token(self, refresh_token: str) -> Dict[str, Any]:
        """
        Refresh the ID token using refresh token
        """
        payload = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token
        }
        
        try:
            response = requests.post(self.refresh_url, json=payload)
            response.raise_for_status()
            
            data = response.json()
            return {
                "success": True,
                "id_token": data["id_token"],
                "refresh_token": data["refresh_token"],
                "expires_in": data["expires_in"]
            }
        except requests.exceptions.RequestException as e:
            return {
                "success": False,
                "error": f"Token refresh failed: {str(e)}",
                "response": response.json() if response.content else None
            }

def test_your_api(id_token: str, refresh_token: str, api_url: str = "http://localhost:8000"):
    """
    Test your verify_firebase_token endpoint with the obtained tokens
    """
    test_payload = {
        "firebase_jwt_token": id_token,
        "firebase_refresh_token": refresh_token
    }
    
    try:
        response = requests.post(
            f"{api_url}/auth/verify_firebase_token",
            json=test_payload,
            headers={"Content-Type": "application/json"}
        )
        
        print(f"API Test Response Status: {response.status_code}")
        print(f"API Test Response: {response.json()}")
        
        return response.status_code == 200
    except Exception as e:
        print(f"API test failed: {str(e)}")
        return False

def main():
    print("🔥 Firebase Authentication Helper")
    print("=" * 50)
    
    # You need to provide your Firebase Web API Key
    # Get this from Firebase Console > Project Settings > General > Web API Key
    api_key = input("Enter your Firebase Web API Key: ").strip()
    
    if not api_key:
        print("❌ API Key is required!")
        sys.exit(1)
    
    email = input("Enter your Firebase user email: ").strip()
    password = input("Enter your Firebase user password: ").strip()
    
    if not email or not password:
        print("❌ Email and password are required!")
        sys.exit(1)
    
    # Initialize Firebase Auth
    auth = FirebaseAuth(api_key)
    
    print("\n🔑 Authenticating with Firebase...")
    result = auth.sign_in_with_email_password(email, password)
    
    if not result["success"]:
        print(f"❌ Authentication failed: {result['error']}")
        if result.get("response"):
            print(f"Response: {json.dumps(result['response'], indent=2)}")
        sys.exit(1)
    
    print("✅ Authentication successful!")
    print(f"User ID: {result['user_id']}")
    print(f"Email: {result['email']}")
    print(f"Token expires in: {result['expires_in']} seconds")
    
    print("\n🎯 Testing your API...")
    api_success = test_your_api(result["id_token"], result["refresh_token"])
    
    if api_success:
        print("✅ Your API test was successful!")
    else:
        print("❌ API test failed. Check your server logs.")
    
    print("\n📋 Tokens for manual testing:")
    print("=" * 50)
    print(f"ID Token (JWT): {result['id_token']}")
    print(f"Refresh Token: {result['refresh_token']}")
    
    print("\n🚀 cURL command to test your API:")
    print("=" * 50)
    curl_command = f"""curl -X POST "http://localhost:8000/auth/verify_firebase_token" \\
     -H "Content-Type: application/json" \\
     -d '{{"firebase_jwt_token": "{result["id_token"]}", "firebase_refresh_token": "{result["refresh_token"]}"}}'"""
    print(curl_command)

if __name__ == "__main__":
    main()