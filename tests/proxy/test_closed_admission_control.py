"""RC10, the closed-admission control.

It is the killing control for mutant P10, which every other row leaves alive.
"""
from sunglasses.proxy import pump


def test_RC10_refused_readmission_preserves_the_settled_answer():
    s = pump.Session()
    assert s.admit_request(17, method='ping', origin='client')
    list(s.read_upstream(b''))
    answer = s.answer_for(17, origin='client')
    assert answer.reason == 'MALFORMED_UPSTREAM'
    assert not s.admit_request(17, method='ping', origin='client')
    assert s.answer_for(17, origin='client') == answer
