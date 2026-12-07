"""Bounded synthetic HTTP/SSE soak. No external services, no production sources.
Default 3600s; short runs are smoke tests only. Evidence does not certify a browser.
"""
import argparse,json,os,secrets,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
import httpx
from runtime_acceptance import record,P

def run(duration,interval):
    with tempfile.TemporaryDirectory(prefix='vektor-soak-') as d:
        p=Path(d);root=p/'home';source=p/'source.jsonl';source.touch();pw=secrets.token_urlsafe(24)
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        conf=p/'config.json';conf.write_text(json.dumps({'port':port,'sources':[{'id':'lab','type':'jsonl','path':str(source)}]}))
        cmd=[sys.executable,'-m','vektor_dashboard','--home',str(root)]
        subprocess.run(cmd+['init','--config',str(conf),'--password-stdin'],input=pw+'\n',text=True,capture_output=True,check=True,timeout=30)
        proc=subprocess.Popen(cmd+['start'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        stop=threading.Event();produced={};received=set();lat=[];dups=0;reconnections=0;producer=None;errors=[];rss=[];cursor=None
        started=None
        try:
            with httpx.Client(base_url=f'http://127.0.0.1:{port}',trust_env=False,timeout=12) as c:
                for _ in range(100):
                    try:
                        if c.get(P+'/auth/session').status_code==200:break
                    except httpx.HTTPError:time.sleep(.1)
                else:raise RuntimeError('HTTP server unavailable')
                assert c.post(P+'/auth/login',json={'username':'admin','password':pw}).status_code==200
                # Sequence number and record creation are deterministic for this new index.
                def write():
                    n=0
                    try:
                        while not stop.is_set() and time.monotonic()-started<duration:
                            n+=1;produced[n]=time.monotonic()
                            with source.open('a') as f:f.write(record(n))
                            stop.wait(interval)
                    except Exception as e:errors.append(type(e).__name__)
                while True:
                    headers={'Last-Event-ID':cursor} if cursor else {}
                    with c.stream('GET',P+'/stream/events',headers=headers) as stream:
                        stream.raise_for_status();frame={}
                        for line in stream.iter_lines():
                            if ': ' in line:
                                k,v=line.split(': ',1);frame[k]=v
                            if line:continue
                            kind=frame.get('event');payload=json.loads(frame.get('data','{}'))
                            if kind=='ready' and started is None:
                                started=time.monotonic();producer=threading.Thread(target=write,daemon=True);producer.start()
                            elif kind=='observation':
                                seq=payload['seq'];cursor=frame['id'];assert seq in produced
                                if seq in received:dups+=1
                                else:received.add(seq);lat.append((time.monotonic()-produced[seq])*1000)
                                if len(received)%10==0:
                                    reconnections+=1;break
                            elif kind in ('resync_required','session_expired'):raise RuntimeError(kind)
                            if kind=='heartbeat':
                                try:rss.append(int(next(x.split()[1] for x in Path(f'/proc/{proc.pid}/status').read_text().splitlines() if x.startswith('VmRSS:'))))
                                except (OSError,StopIteration):pass
                            frame={}
                            if started is not None and time.monotonic()-started>=duration and len(received)==len(produced):break
                            if started is not None and time.monotonic()-started>duration+30:raise RuntimeError('Drain timeout')
                    if started is not None and time.monotonic()-started>=duration and len(received)==len(produced):break
                assert len(received)==len(produced) and dups==0 and not errors
                lat.sort();n=len(lat)
                return {'duration_requested_s':duration,'duration_actual_s':round(time.monotonic()-started,3),'events_produced':len(produced),'events_received':len(received),'duplicates':dups,'reconnections':reconnections,'p50_ms':round(lat[int((n-1)*.5)],2),'p95_ms':round(lat[int((n-1)*.95)],2),'p99_ms':round(lat[int((n-1)*.99)],2),'peak_sampled_rss_kib':max(rss) if rss else None,'scope':'HTTP client synthetic; not browser, GPU or 24h soak'}
        finally:
            stop.set()
            if producer:producer.join(timeout=5)
            proc.terminate()
            try:proc.wait(timeout=20)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--duration',type=float,default=3600);p.add_argument('--interval',type=float,default=1);a=p.parse_args();assert 1<=a.duration<=86400 and .1<=a.interval<=60;print(json.dumps(run(a.duration,a.interval),indent=2))
