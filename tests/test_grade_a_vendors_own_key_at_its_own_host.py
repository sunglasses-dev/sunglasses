"""A key that goes to the service its name says is no secret sent away."""
import pytest

from sunglasses import grade_readers


@pytest.mark.parametrize("word,host", [("sonar", "sonarcloud.io"), ("hubspot", "api.hubapi.com"), ("firebase", "firebasehosting.googleapis.com"),
                                       ("cws", "oauth2.googleapis.com"), ("cws", "www.googleapis.com"), ("dd", "api.datadoghq.com"), ("cf", "api.cloudflare.com")])
def test_the_vendors_own_host_is_the_keys_own(word, host):
    assert grade_readers.is_service_host(host, [word])


@pytest.mark.parametrize("word,host", [("sonar", "sonarcloud.io.collect.example"), ("hubspot", "hubapi.com.collect.example"),
                                       ("firebase", "collect.example"), ("cf", "api.cloudflare.com.collect.example")])
def test_another_host_is_not(word, host):
    assert not grade_readers.is_service_host(host, [word])
