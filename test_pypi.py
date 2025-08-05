import requests
import json

def test_pypi_api(package_name):
    print(f"Testing PyPI API for {package_name}")
    try:
        response = requests.get(f"https://pypi.org/pypi/{package_name}/json", timeout=10)
        print(f"Status code: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            info = data.get('info', {})
            print(f"Package name: {info.get('name')}")
            print(f"Version: {info.get('version')}")
            print(f"License: '{info.get('license')}'")
            print(f"License type: {type(info.get('license'))}")
            
            # Check if license is None or UNKNOWN
            license_text = info.get('license')
            if license_text is None:
                print("License is None")
            elif license_text == '':
                print("License is empty string")
            elif license_text.upper() == 'UNKNOWN':
                print("License is UNKNOWN")
            else:
                print(f"License is: '{license_text}'")
            
            # Print classifiers
            classifiers = info.get('classifiers', [])
            license_classifiers = [c for c in classifiers if c.startswith('License')]
            print(f"License classifiers: {license_classifiers}")
            
            # Print all classifiers for debugging
            print("All classifiers:")
            for classifier in classifiers:
                print(f"  {classifier}")
        else:
            print(f"Error: {response.status_code}")
    except Exception as e:
        print(f"Exception: {e}")

if __name__ == "__main__":
    test_pypi_api("flask")
