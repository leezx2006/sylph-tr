"""Real tokenizer state guards avoid allocating the full union vocabulary."""
import os
from pathlib import Path

import numpy as np
import pytest

@pytest.fixture
def model():
    value=os.environ.get('SYLPH_TR_E5_MODEL_DIR')
    if not value:pytest.skip('Prepared pinned E5 assets required')
    return Path(value)

def test_real_query_does_not_copy_complete_union_vocabulary(model,monkeypatch):
    from tokenizers import Tokenizer
    from sylph_tr.rag.e5_encoder import E5CardEncoder
    original=Tokenizer.get_vocab_size
    def bounded_size(self,with_added_tokens=True):
        if with_added_tokens:
            raise AssertionError('model guard requested a complete union vocabulary copy')
        return original(self,with_added_tokens=False)
    monkeypatch.setattr(Tokenizer,'get_vocab_size',bounded_size)
    with E5CardEncoder(model,mode='query') as encoder:
        assert encoder.count_tokens('签名绑定消息')==11
        vector=np.asarray(list(encoder.embed(['签名绑定消息'],batch_size=1)))
        assert vector.shape==(1,384) and np.isfinite(vector).all()
        assert abs(np.linalg.norm(vector[0])-1)<1e-5

def test_base_vocab_change_hidden_by_added_tokens_is_rejected(model):
    from tokenizers.models import WordLevel
    from sylph_tr.rag.e5_encoder import E5CardEncoder
    with E5CardEncoder(model,mode='query') as encoder:
        vocab=encoder.tokenizer.get_vocab(with_added_tokens=False)
        # <s> remains an added token with ID0. Removing it from the base model
        # changes the base vocabulary, while the union still has250002 entries.
        assert len(vocab)==250002 and vocab['<s>']==0
        del vocab['<s>']
        encoder.tokenizer.model=WordLevel(vocab,unk_token='<unk>')
        assert encoder.tokenizer.get_vocab_size()==250002
        with pytest.raises(ValueError,match='tokenizer|contract'):
            encoder.count_tokens('签名绑定消息')

def test_existing_token_metadata_change_rejected_without_size_change(model):
    from tokenizers import AddedToken
    from sylph_tr.rag.e5_encoder import E5CardEncoder
    with E5CardEncoder(model,mode='query') as encoder:
        encoder.tokenizer.add_tokens([AddedToken('<s>',special=False,normalized=True)])
        assert encoder.tokenizer.get_vocab_size(with_added_tokens=False)==250002
        with pytest.raises(ValueError,match='tokenizer|contract'):
            encoder.revalidate_contract()
