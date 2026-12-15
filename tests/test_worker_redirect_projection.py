from api.runtime.worker_projection import runtime_destination_records


def test_stopped_locations_are_not_contacts_but_final_and_followed_urls_stay():
    origin = "https://example.test/"
    outside = "https://other.test/"
    http = {"request_url": origin, "final_url": origin, "redirect_chain": [
        {"status": 302, "location": outside, "followed": False},
    ]}
    assert runtime_destination_records({"http": http}, {})[0]["redirect_urls"] == []
    http["redirect_chain"][0]["followed"] = True
    assert runtime_destination_records({"http": http}, {})[0]["redirect_urls"] == [outside]
    http["redirect_chain"] = [{"url": outside, "location": origin, "followed": False}]
    assert runtime_destination_records({"http": http}, {})[0]["redirect_urls"] == [outside]
    http["redirect_chain"] = [outside]
    assert runtime_destination_records({"http": http}, {})[0]["redirect_urls"] == [outside]
