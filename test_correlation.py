from backend.analyzers.correlation_engine import correlate_profiles

profiles = [
    {
        "platform": "github",
        "username": "alex_dev",
        "name": "Alex Kumar",
        "email": "alex@gmail.com",
        "location": "Bangalore",
        "phone": "9876543210"
    },
    {
        "platform": "reddit",
        "username": "alex_dev",
        "name": "Alex",
        "email": "alex@gmail.com",
        "location": "Bangalore",
        "phone": "9876543210"
    },
    {
        "platform": "linkedin",
        "username": "alexkumar",
        "name": "Alex Kumar",
        "email": "different@gmail.com",
        "location": "Bangalore"
    }
]

results = correlate_profiles(profiles)

for result in results:
    print("\n-----------------------------")
    for key, value in result.items():
        print(f"{key}: {value}")