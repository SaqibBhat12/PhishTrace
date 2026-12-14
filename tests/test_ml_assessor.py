from modules import ml_assessor


class _FakeForest:
    def predict_proba(self, matrix):
        assert len(matrix)==1 and len(matrix[0])==19
        return [[0.1,0.9]]


def test_random_forest_is_url_only_advisory_not_probability_or_risk_score(monkeypatch):
    monkeypatch.setattr(ml_assessor.config,"ML_ENABLED",True)
    monkeypatch.setattr(ml_assessor,"_load_candidate",lambda:(_FakeForest(),{"validation_threshold":0.5,"model_version":"fixture-v1","dataset_sha256":"data-hash","artifact_sha256":"model-hash"}))
    result=ml_assessor.assess_url("https://example.com/login")
    assert result["status"]=="completed"
    assert result["prediction"]=="PHISHING_LIKE_URL"
    assert result["model_score"]==0.9
    assert result["model_score_scale"]=="0_to_1_uncalibrated"
    assert result["threshold"]==0.5
    assert result["advisory_only"] is True
    assert "probability" not in result


def test_disabled_random_forest_returns_no_classification(monkeypatch):
    monkeypatch.setattr(ml_assessor.config,"ML_ENABLED",False)
    result=ml_assessor.assess_url("https://example.com/")
    assert result["status"]=="disabled"
    assert result["prediction"] is None


def test_redirect_chain_scores_each_observed_destination_and_selects_strongest(monkeypatch):
    calls=[]
    def controlled(url):
        calls.append(url)
        score=0.92 if "clickid" in url else 0.2
        return {"status":"completed","model":"fixture","prediction":"PHISHING_LIKE_URL" if score>=0.5 else "NO_PHISHING_LIKE_URL_PATTERN",
                "model_score":score,"model_score_scale":"0_to_1_uncalibrated","threshold":0.5,
                "explanation":"controlled","advisory_only":True,"model_version":"fixture"}
    monkeypatch.setattr(ml_assessor,"assess_url",controlled)
    result=ml_assessor.assess_redirect_chain("https://ads.example/campaign",{
        "redirects":[{"destination_url":"https://tracker.example/out?clickid=abc"}],
        "final_url":"https://tracker.example/out?clickid=abc"})
    assert len(calls)==2  # submitted URL plus deduplicated destination/final URL
    assert result["prediction"]=="PHISHING_LIKE_URL"
    assert result["model_score"]==0.92
    assert result["urls_assessed"]==2
    assert result["strongest_match"]=={"role":"redirect destination 1","hop_index":1}
    assert "abc" not in repr(result)  # the redirect token is not persisted in model summary


def test_redirect_chain_scores_encoded_ad_destination_without_following_it(monkeypatch):
    calls=[]
    def controlled(url):
        calls.append(url)
        score=0.99 if "https://account-login.example" in url else 0.1
        return {"status":"completed","model":"fixture","prediction":"PHISHING_LIKE_URL" if score>=0.5 else "NO_PHISHING_LIKE_URL_PATTERN",
                "model_score":score,"model_score_scale":"0_to_1_uncalibrated","threshold":0.5,
                "explanation":"controlled","advisory_only":True,"model_version":"fixture"}
    monkeypatch.setattr(ml_assessor,"assess_url",controlled)
    result=ml_assessor.assess_redirect_chain(
        "https://ads.example/click?target=https%3A%2F%2Faccount-login.example%2Fverify",{"redirects":[]})
    assert len(calls)==2
    assert result["prediction"]=="PHISHING_LIKE_URL"
    assert result["strongest_match"]["role"].startswith("embedded URL (target)")
