import pytest
import requests

# ==================== GLOBAL CONFIGURATION ====================
BASE_URL = "https://ocapicep-internal-qa.netgear.com/api/v2"

COMMON_HEADERS = {
    "Content-Type": "application/json"
}

# ==================== TEST FUNCTIONS ====================
def test_tc001_successful_user_registration_with_required_and_optional_fields():
    """
    Test ID: TC001
    Name: Successful User Registration with Required and Optional Fields
    Expected behavior: Asserts that the API returns a 200 status and a valid token for a successful registration with all fields.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "valid-session-token"
    }
    payload = {
      "email": "new.user.positive@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "receiveCommunications": "1",
      "firstName": "John",
      "language": "en",
      "lastName": "Doe",
      "mailProgram": "1"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    response_json = response.json()
    assert response_json['meta']['code'] == 200
    assert response_json['data']['_type'] == "AccessTokenV2"
    assert isinstance(response_json['data']['token'], str)
    assert isinstance(response_json['data']['userId'], str)
    assert response_json['data']['authCompleted'] is True
    assert response_json['data']['MFA_State'] == "ENABLED"

def test_tc002_attempt_to_register_with_an_existing_email():
    """
    Test ID: TC002
    Name: Attempt to Register with an Existing Email
    Expected behavior: Asserts that the API returns a 400 error code within a 200 status response when the email already exists.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "valid-session-token"
    }
    payload = {
      "email": "existing.user@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "firstName": "Jane",
      "lastName": "Doe"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9013,
        "message": "Account already exists"
      }
    }
    assert response.json() == expected_response

def test_tc003_registration_attempt_missing_a_required_field_email():
    """
    Test ID: TC003
    Name: Registration Attempt Missing a Required Field (email)
    Expected behavior: Asserts that the API returns a validation error when the required 'email' field is missing.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "valid-session-token"
    }
    payload = {
      "password": "Pass@1234",
      "country": "US",
      "firstName": "Missing",
      "lastName": "Email"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error"
      }
    }
    assert response.json() == expected_response

def test_tc004_registration_attempt_with_invalid_payload_malformed_json():
    """
    Test ID: TC004
    Name: Registration Attempt with Invalid Payload (Malformed JSON)
    Expected behavior: Asserts that the API returns an 'Invalid payload' error when the request body is not valid JSON.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "valid-session-token"
    }
    malformed_payload = '{"email": "test@yopmail.com", "password": "Pass@1234",'
    response = requests.post(url, headers=headers, data=malformed_payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9277,
        "message": "Invalid payload"
      }
    }
    assert response.json() == expected_response

def test_tc005_registration_attempt_without_api_key_header():
    """
    Test ID: TC005
    Name: Registration Attempt without API Key Header
    Expected behavior: Asserts that the API returns a 401 Unauthorized error when the API key header is missing.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-session-token": "valid-session-token"
    }
    payload = {
      "email": "test.user@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "firstName": "No",
      "lastName": "ApiKey"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 401
    expected_response = {
      "error": {
        "message": "Unauthorized"
      }
    }
    assert response.json() == expected_response

def test_tc006_registration_attempt_with_an_empty_session_token():
    """
    Test ID: TC006
    Name: Registration Attempt with an Empty Session Token
    Expected behavior: Asserts that the API returns an error indicating the session token is empty.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": ""
    }
    payload = {
      "email": "test.user@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "firstName": "Empty",
      "lastName": "Token"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9415,
        "message": "X-Dreamfactory-Session-Token is empty"
      }
    }
    assert response.json() == expected_response

def test_tc007_registration_attempt_with_an_invalid_session_token():
    """
    Test ID: TC007
    Name: Registration Attempt with an Invalid Session Token
    Expected behavior: Asserts that the API returns an error indicating the session token is invalid.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "this-is-not-a-valid-token"
    }
    payload = {
      "email": "test.user@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "firstName": "Invalid",
      "lastName": "Token"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9414,
        "message": "X-Dreamfactory-Session-Token is Invalid"
      }
    }
    assert response.json() == expected_response

def test_tc008_registration_attempt_with_an_expired_session_token():
    """
    Test ID: TC008
    Name: Registration Attempt with an Expired Session Token
    Expected behavior: Asserts that the API returns an error indicating the session token is expired.
    """
    url = f"{BASE_URL}/ocRegister_MFA"
    headers = {
      "Content-Type": "application/json",
      "x-dreamfactory-api-key": "175208f843081dc7d9addad1e372c51c04c4c3dd54834a500d85955f71742a34",
      "x-dreamfactory-session-token": "a-valid-but-expired-token"
    }
    payload = {
      "email": "test.user@yopmail.com",
      "password": "Pass@1234",
      "country": "US",
      "firstName": "Expired",
      "lastName": "Token"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9413,
        "message": "X-Dreamfactory-Session-Token is expired"
      }
    }
    assert response.json() == expected_response

def test_tc009_verify_api_returns_401_unauthorized_without_valid_authentication_token():
    """
    Test ID: TC009
    Name: Verify API returns 401 Unauthorized without valid authentication token
    Expected behavior: The API should return a 401 status code and an 'Unauthorized' message.
    """
    endpoint = "/api/v2/devices/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "serialNumber": "SOMEVALIDSN123"
    }
    expected_status = 401
    expected_response = {
      "meta": {
        "code": 401,
        "message": "Unauthorized"
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc010_verify_error_when_providing_a_serial_number_that_is_not_found():
    """
    Test ID: TC010
    Name: Verify error when providing a serial number that is not found
    Expected behavior: The API should return a 400 status code with a 'Serial number detail not found' error.
    """
    endpoint = "/api/v2/devices/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json",
      "Authorization": "Bearer valid_token"
    }
    payload = {
      "serialNumber": "NONEXISTENTSN456"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9008,
        "message": "Serial number detail not found"
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc011_verify_validation_error_for_invalid_email_format_during_user_registration():
    """
    Test ID: TC011
    Name: Verify validation error for invalid email format during user registration
    Expected behavior: The API should return a 400 status code with a specific validation error for the email format.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "email": "wac",
      "password": "ValidPassword123",
      "firstName": "John",
      "lastName": "Doe"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error",
        "validationErrors": {
          "_type": "_Collection",
          "items": [
            {
              "propertyPath": "email",
              "invalidValue": "wac",
              "message": "Email must be between 6-190 symbols in public email format"
            }
          ]
        }
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc012_verify_validation_error_for_a_password_that_does_not_meet_complexity_requirements():
    """
    Test ID: TC012
    Name: Verify validation error for a password that does not meet complexity requirements
    Expected behavior: The API should return a 400 status code with a detailed password complexity validation error.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "email": "john.doe@example.com",
      "password": "P",
      "firstName": "John",
      "lastName": "Doe"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error",
        "validationErrors": {
          "_type": "_Collection",
          "items": [
            {
              "propertyPath": "password",
              "invalidValue": "P",
              "message": "Password must contain at least one [0-9] digit; password must contain at least one [A-Z] character; password must contain at least one [a-z] character; password must be between 6-128 characters"
            }
          ]
        }
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc013_verify_api_returns_multiple_validation_errors_for_invalid_password_and_country_code():
    """
    Test ID: TC013
    Name: Verify API returns multiple validation errors for invalid password and country code
    Expected behavior: The API should return a 400 status code with a list of validation errors for both password and country.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "email": "jane.doe@example.com",
      "password": "P",
      "firstName": "Jane",
      "lastName": "Doe",
      "country": "IN3445"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error",
        "validationErrors": {
          "_type": "_Collection",
          "items": [
            {
              "propertyPath": "password",
              "invalidValue": "P",
              "message": "Password must contain at least one [0-9] digit; password must contain at least one [A-Z] character; password must contain at least one [a-z] character; password must be between 6-128 characters"
            },
            {
              "propertyPath": "country",
              "invalidValue": "IN3445",
              "message": "two letter country code according to ISO 3166-2"
            }
          ]
        }
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc014_verify_validation_error_for_an_empty_last_name():
    """
    Test ID: TC014
    Name: Verify validation error for an empty last name
    Expected behavior: The API should return a 400 status code with a validation error for the empty lastName field.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "email": "test.user@example.com",
      "password": "ValidPassword123",
      "firstName": "Test",
      "lastName": ""
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error",
        "validationErrors": {
          "_type": "_Collection",
          "items": [
            {
              "propertyPath": "lastName",
              "invalidValue": "",
              "message": "lastName must be between 1-64 symbols"
            }
          ]
        }
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc015_verify_validation_error_for_an_empty_first_name():
    """
    Test ID: TC015
    Name: Verify validation error for an empty first name
    Expected behavior: The API should return a 400 status code with a validation error for the empty firstName field.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json"
    }
    payload = {
      "email": "test.user@example.com",
      "password": "ValidPassword123",
      "firstName": "",
      "lastName": "User"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "code": 400,
        "error": 9001,
        "message": "Resource validation error",
        "validationErrors": {
          "_type": "_Collection",
          "items": [
            {
              "propertyPath": "firstName",
              "invalidValue": "",
              "message": "firstName must be between 1-64 symbols"
            }
          ]
        }
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc016_verify_error_for_an_invalid_serial_number_format():
    """
    Test ID: TC016
    Name: Verify error for an invalid serial number format
    Expected behavior: The API should return a 400 status code with an 'Invalid serial number' error message.
    """
    endpoint = "/api/v2/devices/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
      "Content-Type": "application/json",
      "Authorization": "Bearer valid_token"
    }
    payload = {
      "serialNumber": "INVALID-SN-FORMAT"
    }
    expected_status = 400
    expected_response = {
      "meta": {
        "error": "9007",
        "code": 400,
        "message": "Invalid serial number"
      }
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    assert response.status_code == expected_status
    assert response.json() == expected_response

def test_tc017_verify_error_when_attempting_to_register_an_already_registered_serial_number():
    """
    Test ID: TC017
    Name: Verify error when attempting to register an already registered serial number
    Expected behavior: The API should return a 400 Bad Request with a specific error message when trying to register a device with a serial number that already exists.
    """
    endpoint = "/api/v2/devices/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer valid_token"
    }
    request_body = {
        "serialNumber": "ALREADYREGISTEREDSN123"
    }
    response = requests.post(url, headers=headers, json=request_body)
    assert response.status_code == 400
    expected_response = {
        "meta": {
            "error": "9034",
            "code": 400,
            "message": "serial number already registered"
        }
    }
    assert response.json() == expected_response

def test_tc018_verify_error_when_mandatory_opt_in_flag_is_missing_from_request():
    """
    Test ID: TC018
    Name: Verify error when mandatory Opt-In flag is missing from request
    Expected behavior: The API should return a 400 Bad Request with a specific error message when the 'optIn' flag is missing from the user registration payload.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
        "Content-Type": "application/json"
    }
    request_body = {
        "email": "test.user@example.com",
        "password": "ValidPassword123",
        "firstName": "Test",
        "lastName": "User"
    }
    response = requests.post(url, headers=headers, json=request_body)
    assert response.status_code == 400
    expected_response = {
        "meta": {
            "error": "7",
            "code": 400,
            "message": "Opt - In Flag is mandatory"
        }
    }
    assert response.json() == expected_response

def test_tc019_verify_successful_user_registration_with_valid_data():
    """
    Test ID: TC019
    Name: Verify successful user registration with valid data
    Expected behavior: The API should return a 201 Created status and a success message when a new user is registered with all valid and required data.
    """
    endpoint = "/api/v2/users/register"
    url = f"{BASE_URL}{endpoint}"
    headers = {
        "Content-Type": "application/json"
    }
    request_body = {
        "email": "new.user@example.com",
        "password": "StrongPassword123!",
        "firstName": "New",
        "lastName": "User",
        "country": "US",
        "optIn": True
    }
    response = requests.post(url, headers=headers, json=request_body)
    assert response.status_code == 201
    response_data = response.json()
    expected_meta = {
        "code": 201,
        "message": "User created successfully."
    }
    assert response_data["meta"] == expected_meta
    assert "data" in response_data
    assert "userId" in response_data["data"]
    assert isinstance(response_data["data"]["userId"], str)