from backend.risk_engine.risk_classifier import classify_risk

test_scores = [10, 30, 50, 70, 90]

for score in test_scores:
    print(f"Score: {score} → Risk: {classify_risk(score)}")