#!/usr/bin/env python3
"""Offline multilingual-e5-small inference bridge. stdout is machine protocol only."""
import argparse, json, sys
from pathlib import Path
import torch
from transformers import AutoTokenizer, AutoModel

p=argparse.ArgumentParser(); p.add_argument('--model',required=True); p.add_argument('--catalog',required=True); p.add_argument('--threshold',type=float,default=0.75); a=p.parse_args()
try:
    root=Path(a.model); catalog=json.loads(Path(a.catalog).read_text(encoding='utf-8'))
    tok=AutoTokenizer.from_pretrained(str(root),local_files_only=True,use_fast=True)
    model=AutoModel.from_pretrained(str(root),local_files_only=True,safetensors=True).eval()
    torch.set_num_threads(1)
    # Use title-only category pairs. official_text/search_description are deliberately ignored.
    rows=catalog.get('categories',[]); seen=set(); positions=[]
    for row in rows:
        key=(str(row['position_id']),str(row['section_title']))
        if key not in seen: seen.add(key); positions.append({'position_id':key[0],'section_title':key[1]})
    if not positions: raise ValueError('catalog has no title-only positions')
    def embed(text):
        enc=tok('passage: '+text,return_tensors='pt',truncation=True,max_length=512)
        with torch.inference_mode():
            h=model(**enc).last_hidden_state
            mask=enc['attention_mask'].unsqueeze(-1).to(h.dtype)
            v=(h*mask).sum(1)/mask.sum(1).clamp(min=1)
            v=torch.nn.functional.normalize(v,p=2,dim=1)
        return v[0]
    title_vec=torch.stack([embed(x['section_title']) for x in positions])
    print(json.dumps({'ready':True}),flush=True)
    for line in sys.stdin:
        try:
            req=json.loads(line)
            if req.get('op')=='stop': break
            job=req['job']; text=job['text']
            # Fast tokenizer offsets make chunks cover the full character stream with overlap.
            enc=tok('passage: '+text,add_special_tokens=False,return_offsets_mapping=True)
            ids=enc['input_ids']; offsets=enc['offset_mapping']; chunks=[]
            limit=450; stride=400
            for start in range(0,max(1,len(ids)),stride):
                end=min(len(ids),start+limit)
                if start>=end: break
                lo=offsets[start][0]; hi=offsets[end-1][1]
                # subtract prefix character offsets to map back to original document
                lo=max(0,lo-len('passage: ')); hi=max(lo,hi-len('passage: '))
                chunk=text[lo:hi]
                if chunk.strip(): chunks.append((chunk,lo,hi))
                if end==len(ids): break
            best={}
            for chunk,lo,hi in chunks:
                v=embed(chunk)
                scores=torch.mv(title_vec,v)
                for i,score in enumerate(scores.tolist()):
                    item=positions[i]; key=item['position_id']
                    if key not in best or score>best[key]['similarity']:
                        best[key]={'position_id':key,'section_title':item['section_title'],'similarity':score,'matched_text':chunk[:1200],'locator':f'char:{lo}-{hi}'}
            # Avoid inventing a probability threshold; threshold is explicit configuration in a future calibration pass.
            matches=[x for x in sorted(best.values(),key=lambda x:x['similarity'],reverse=True) if x['similarity']>=a.threshold][:10]
            print(json.dumps({'matches':matches},ensure_ascii=False),flush=True)
        except Exception as e: print(json.dumps({'error':str(e)},ensure_ascii=False),flush=True)
except Exception as e:
    print(json.dumps({'ready':False,'error':str(e)},ensure_ascii=False),flush=True); sys.exit(1)
