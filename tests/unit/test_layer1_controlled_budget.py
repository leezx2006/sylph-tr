"""A repeated directory/process may not reset call or fee reservations."""
import importlib
from pathlib import Path
import sys
from urllib.request import Request
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/evaluation'))


def api():
    return importlib.import_module('layer1_controlled_execution')


def authorization(limit=2):
    return {'plan_sha256':'a'*64,'authorization':'operator_asserts_user_approval',
        'max_attempts':limit,'max_fee_cny':'2.00','reserved_fee_per_attempt_cny':'1.00',
        'endpoint':'https://provider.example.test/chat/completions'}


def test_zero_or_missing_budget_never_reaches_transport(tmp_path):
    calls=[]
    with pytest.raises(ValueError,match='authorization'):
        api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,None,'a'*64,lambda:'op')
    bad=authorization(0)
    with pytest.raises(ValueError,match='budget'):
        api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,bad,'a'*64,lambda:'op')
    assert calls==[]


def test_reservations_survive_reload_and_failed_call_consumes_a_slot(tmp_path):
    request=Request(authorization()['endpoint'],data=b'{}')
    def fail(*args,**kwargs):
        raise TimeoutError('provider outcome unknown')
    first=api().AttemptBudgetTransport(fail,tmp_path,authorization(),'a'*64,lambda:'first')
    with pytest.raises(TimeoutError):
        first(request,timeout=1)
    calls=[]
    second=api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,authorization(),'a'*64,lambda:'second')
    second(request,timeout=1)
    assert second.used_attempts()==2 and str(second.reserved_fee())=='2.00'
    third=api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,authorization(),'a'*64,lambda:'third')
    with pytest.raises(ValueError,match='budget'):
        third(request,timeout=1)
    assert calls==[1]


def test_uncertain_operation_cannot_repeat_or_increase_frozen_authorization(tmp_path):
    req=Request(authorization()['endpoint'],data=b'{}')
    calls=[]
    wrapper=api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,authorization(),'a'*64,lambda:'same-operation')
    wrapper(req,timeout=1)
    with pytest.raises(ValueError,match='duplicate|uncertain'):
        wrapper(req,timeout=1)
    changed=authorization();changed['max_fee_cny']='20.00'
    with pytest.raises(ValueError,match='binding'):
        api().AttemptBudgetTransport(lambda *a,**k:calls.append(1),tmp_path,changed,'a'*64,lambda:'new-op')
    assert calls==[1]

