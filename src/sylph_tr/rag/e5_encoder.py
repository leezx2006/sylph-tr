"""Pinned offline E5 encoder for the existing source-bound public-card index."""
from __future__ import annotations

import hashlib
import importlib.metadata
import os
from pathlib import Path
import platform
from typing import Sequence

import numpy as np

from sylph_tr.rag.card_encoding_view import VIEW_VERSION, validate_encoding_view_version

MODEL_ID='intfloat/multilingual-e5-small'
MODEL_REVISION='614241f622f53c4eeff9890bdc4f31cfecc418b3'
MAX_TOKENS=512
DIMENSIONS=384
MODEL_FILES={
    'README.md':'0038de97aee16258cecbad7ffda4b4febd6953e747a00e0ddbc8e6ed241e9c1c',
    'config.json':'69137736cab8b8903a07fe8afaafdda25aac55415a12a55d1bffa9f581abf959',
    '1_Pooling/config.json':'987f7a67a38fa564c849bb5d277c52ab9088a84368fc0be31a354125aebb12a0',
    'tokenizer.json':'0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39',
    'tokenizer_config.json':'a1d6bc8734a6f635dc158508bef000f8e2e5a759c7d92f984b2c86e5ff53425b',
    'special_tokens_map.json':'d05497f1da52c5e09554c0cd874037a083e1dc1b9cfd48034d1c717f1afc07a7',
    'onnx/model.onnx':'ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665',
}
WEIGHT_SHA256=MODEL_FILES['onnx/model.onnx']
TOKENIZER_SHA256=MODEL_FILES['tokenizer.json']

def verify_model_artifacts(model_dir: Path) -> dict[str,str]:
    digests={}
    names = ('onnx/model.onnx', 'tokenizer.json',
             *(name for name in MODEL_FILES if name not in ('onnx/model.onnx', 'tokenizer.json')))
    for name in names:
        expected = MODEL_FILES[name]
        path=Path(model_dir)/name
        if not path.is_file():
            raise ValueError(f'E5 pinned model file missing: {name}')
        with path.open('rb') as stream:
            actual=hashlib.file_digest(stream,'sha256').hexdigest()
        if actual!=expected:
            label = 'weight' if name == 'onnx/model.onnx' else 'model file'
            raise ValueError(f'E5 {label} digest differs from pinned revision: {name}')
        digests[name]=actual
    return digests

def e5_encoder_fingerprint(model_dir: Path, *, encoding_view_version: str = VIEW_VERSION) -> dict:
    validate_encoding_view_version(encoding_view_version)
    files=verify_model_artifacts(model_dir)
    return _e5_encoder_contract(files, encoding_view_version=encoding_view_version)

def _e5_encoder_contract(files: dict[str,str], *, encoding_view_version: str = VIEW_VERSION) -> dict:
    validate_encoding_view_version(encoding_view_version)
    dependencies={name:importlib.metadata.version(name) for name in ('onnxruntime','tokenizers','numpy','faiss-cpu')}
    dependencies['python']=platform.python_version()
    return {'schema_version':'sylph-tr.public-card-encoder-contract/2.0',
        'model':MODEL_ID,'runtime_model':'sylph-tr/multilingual-e5-small-onnx-mean-v1',
        'model_source':MODEL_ID,'model_file_sha256':WEIGHT_SHA256,
        'model_revision':MODEL_REVISION,'weight_revision':MODEL_REVISION,'tokenizer_revision':MODEL_REVISION,
        'model_files_sha256':files,'tokenizer_assets_sha256':{name:files[name] for name in (
            'tokenizer.json','tokenizer_config.json','special_tokens_map.json')},
        'pooling':'masked_mean','encoder_normalization':True,'index_normalization_l2':True,
        'dimensions':DIMENSIONS,'max_input_tokens':MAX_TOKENS,
        'document_prefix':'passage: ','query_prefix':'query: ',
        'vector_dtype':'float32','text_projection_version':encoding_view_version,'view_version':encoding_view_version,
        'execution_lock':{'schema_version':'sylph-tr.card-encoder-execution/1.0',
            'dependencies':dependencies,'providers':['CPUExecutionProvider'],
            'enable_cpu_mem_arena':False,'output_dtype':'float32','quantization':'none',
            'intra_op_threads':1,'inter_op_threads':1,'max_batch_size':4}}

def make_e5_batch(texts: Sequence[str], *, prefix: str, tokenizer,
                  max_tokens: int, pad_token_id: int):
    if prefix not in ('query: ','passage: ') or not texts:
        raise ValueError('E5 requires a nonempty batch and its official retrieval prefix')
    if type(max_tokens) is not int or max_tokens<1 or type(pad_token_id) is not int:
        raise ValueError('E5 requires a valid tokenizer limit and padding ID')
    if any(not isinstance(value,str) or not value.strip() for value in texts):
        raise ValueError('E5 requires nonempty text')
    tokenizer.no_truncation();tokenizer.no_padding()
    encoded=tokenizer.encode_batch([prefix+value for value in texts])
    counts=[len(value.ids) for value in encoded]
    if max(counts)>max_tokens:
        raise ValueError('E5 input exceeds the pinned token limit')
    width=max(counts)
    batch={'input_ids':np.full((len(encoded),width),pad_token_id,dtype=np.int64),
        'attention_mask':np.zeros((len(encoded),width),dtype=np.int64),
        'token_type_ids':np.zeros((len(encoded),width),dtype=np.int64)}
    for index,value in enumerate(encoded):
        end=len(value.ids)
        batch['input_ids'][index,:end]=value.ids
        batch['attention_mask'][index,:end]=value.attention_mask
        batch['token_type_ids'][index,:end]=value.type_ids
    return batch,counts

def masked_mean_l2(hidden,attention_mask):
    hidden=np.asarray(hidden,dtype=np.float32)
    attention_mask=np.asarray(attention_mask)
    if (hidden.ndim!=3 or attention_mask.shape!=hidden.shape[:2]
            or not np.isfinite(hidden).all() or not np.isin(attention_mask,(0,1)).all()
            or not attention_mask.any(axis=1).all()):
        raise ValueError('E5 returned invalid hidden states or attention mask')
    active=attention_mask[:,:,None].astype(np.float32)
    pooled=(hidden*active).sum(axis=1)/active.sum(axis=1)
    norm=np.linalg.norm(pooled,axis=1,keepdims=True)
    if not np.isfinite(norm).all() or (norm<=0).any():
        raise ValueError('E5 returned a zero or nonfinite vector')
    return np.asarray(pooled/norm,dtype=np.float32)

class E5CardEncoder:
    """Encode raw views in one fixed mode; never download or truncate inputs."""
    def __init__(self,model_dir:Path,*,mode:str,threads:int=1,encoding_view_version:str=VIEW_VERSION):
        self._view_version=validate_encoding_view_version(encoding_view_version)
        if mode not in ('document','query') or type(threads) is not int or threads!=1:
            raise ValueError('E5 profile requires explicit document/query mode and one CPU thread')
        self.model_dir=Path(model_dir)
        self._guard=None
        self._closed=False
        self._mode=mode
        self._session=None
        try:
            if mode=='query' and os.name=='nt':
                from sylph_tr.rag.model_asset_guard import WindowsModelAssetGuard
                self._guard=WindowsModelAssetGuard(self.model_dir,MODEL_FILES)
                self.fingerprint=_e5_encoder_contract(self._guard.verified_digests,encoding_view_version=self._view_version)
            else:
                self.fingerprint=e5_encoder_fingerprint(self.model_dir,encoding_view_version=self._view_version)
            from tokenizers import Tokenizer
            self.tokenizer=Tokenizer.from_file(str(self.model_dir/'tokenizer.json'))
            self.tokenizer.no_truncation();self.tokenizer.no_padding()
            self.pad=self.tokenizer.token_to_id('<pad>')
            if self.pad is None:
                raise ValueError('E5 tokenizer has no padding token')
            self._loaded_tokenizer=self.tokenizer
            self._loaded_pad=self.pad
            self._loaded_vocabulary=self._vocabulary_state()
        except FileNotFoundError as exc:
            self.close()
            raise ValueError(f'E5 pinned model file missing: {exc}') from exc
        except BaseException:
            self.close()
            raise
        self.prefix='passage: ' if mode=='document' else 'query: '

    def _vocabulary_state(self):
        # Added tokens can overlap the base vocabulary. Check both components
        # directly; asking for their union size clones the full model map.
        return (self.tokenizer.get_vocab_size(with_added_tokens=False),tuple((index,token.content,
            token.special,token.normalized,token.single_word,token.lstrip,token.rstrip)
            for index,token in sorted(self.tokenizer.get_added_tokens_decoder().items())))

    def _check_loaded_mode(self)->None:
        if self._closed:
            raise ValueError('E5 encoder is closed; restart required')
        expected='passage: ' if self._mode=='document' else 'query: '
        if (self.prefix!=expected or self.tokenizer is not self._loaded_tokenizer
                or self.pad!=self._loaded_pad or self._vocabulary_state()!=self._loaded_vocabulary):
            raise ValueError('E5 loaded prefix/tokenizer execution contract changed')

    def revalidate_contract(self)->dict:
        self._check_loaded_mode()
        if self._guard is None:
            current=e5_encoder_fingerprint(self.model_dir,encoding_view_version=self._view_version)
        else:
            if self.model_dir.absolute()!=self._guard.root:
                raise ValueError('E5 model path execution contract changed')
            current=_e5_encoder_contract(self._guard.verified_digests,encoding_view_version=self._view_version)
        if current!=self.fingerprint:
            raise ValueError('E5 encoder execution contract changed; rebuild and restart required')
        return current

    def close(self)->None:
        self._closed=True
        self._session=None
        if self._guard is not None:
            self._guard.close()

    def __enter__(self):
        self.revalidate_contract()
        return self

    def __exit__(self,*_args):self.close()

    def __del__(self):
        if hasattr(self,'_guard'):self.close()

    def count_tokens(self,text:str)->int:
        self._check_loaded_mode()
        if not isinstance(text,str) or not text.strip():
            raise ValueError('E5 requires nonempty text')
        return len(self.tokenizer.encode(self.prefix+text).ids)

    def embed(self,texts:Sequence[str],batch_size:int=4):
        self.revalidate_contract()
        if type(batch_size) is not int or batch_size<1 or not texts:
            raise ValueError('E5 batch size and texts must be nonempty and positive')
        # Validate the entire requested batch before constructing a session.
        for text in texts:
            if self.count_tokens(text)>MAX_TOKENS:
                raise ValueError('E5 input exceeds the pinned token limit')
        if self._session is None:
            import onnxruntime as ort
            options=ort.SessionOptions()
            options.intra_op_num_threads=1;options.inter_op_num_threads=1
            options.enable_cpu_mem_arena=False
            self._session=ort.InferenceSession(str(self.model_dir/'onnx/model.onnx'),
                sess_options=options,providers=['CPUExecutionProvider'])
        bounded=min(batch_size,4)
        for start in range(0,len(texts),bounded):
            batch,_counts=make_e5_batch(texts[start:start+bounded],prefix=self.prefix,
                tokenizer=self.tokenizer,max_tokens=MAX_TOKENS,pad_token_id=self.pad)
            vectors=masked_mean_l2(self._session.run(None,batch)[0],batch['attention_mask'])
            if vectors.shape!=(min(bounded,len(texts)-start),DIMENSIONS):
                raise ValueError('E5 returned the wrong vector dimensions')
            self.revalidate_contract()
            yield from vectors
