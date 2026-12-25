"""A host that copies a vendor's own domain, or stands on a domain the vendor hands to others for pages, is not a self-run copy of that service."""
import pytest

from sunglasses import grade_readers as readers

WORDS = ("github", "gitlab", "sentry")


@pytest.mark.parametrize("host", ["api.github.com.collect.example.com", "github.com.collect.example.com", "github.com-collect.example.com",
                                  "collect.github.io", "collect.gitlab.io", "name-8000.app.github.dev", "api.sentry.io.collect.example.com",
                                  "gitlab.com.collect.example.net"])
def test_it_is_not_taken_for_a_self_run_host(host):
    assert not readers.is_self_run_host(host, WORDS)


@pytest.mark.parametrize("host", ["github.acme.example.com", "gitlab.mycompany.example.com", "sentry.acme.com", "api.github.acme.com",
                                  "github.corp.io", "github.example.co.uk", "git.github.acme.com"])
def test_a_self_run_host_stays_one(host):
    assert readers.is_self_run_host(host, WORDS)


@pytest.mark.parametrize("host", ["api.github.com", "raw.githubusercontent.com", "github.com", "o1.ingest.sentry.io", "gitlab.com"])
def test_the_vendors_own_host_stays_its_own(host):
    assert readers.is_service_host(host, WORDS)
