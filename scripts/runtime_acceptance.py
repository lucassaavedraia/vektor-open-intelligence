"""Independent local process, HTTP/SSE, optional real MCP SDK and Chromium.
All records are synthetic documentation addresses; no external connections.
"""
import argparse, asyncio, hashlib, json, os, secrets, socket, subprocess, sys, tempfile, time
from datetime import datetime,timezone,timedelta
from pathlib import Path
import httpx

P='/api/vektor/v1'
def stamp():return datetime.now(timezone.utc).isoformat()
def record(i):return json.dumps({'schema_version':'1.0','event_id':f'fixture-{i}','processed_at':stamp(),'source_ip':'192.0.2.5','categories':['SCANNER'],'finding_count':1,'sanitized_path':'/example'})+'\n'
async def mcp_check(command,root,token_name):
    from mcp import ClientSession,StdioServerParameters
    from mcp.client.stdio import stdio_client
    params=StdioServerParameters(command=command[0],args=command[1:]+['--home',str(root),'mcp-serve','--token-name',token_name])
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            handshake=await session.initialize();tools=await session.list_tools();names=[t.name for t in tools.tools]
            expected={'vektor_health','vektor_overview','vektor_search_events','vektor_ip_intelligence','vektor_geo_overview','vektor_top_origins','vektor_categories','vektor_timeline','vektor_targets','vektor_sources','vektor_data_quality','vektor_stream_status','vektor_detection_rules','vektor_compare_periods','vektor_security_report'}
            assert set(names)==expected and len(names)==15
            assert all(t.inputSchema.get('type')=='object' for t in tools.tools)
            assert all(t.annotations and t.annotations.model_dump(by_alias=True).get('readOnlyHint') is True and t.annotations.model_dump(by_alias=True).get('destructiveHint') is False and t.annotations.model_dump(by_alias=True).get('openWorldHint') is False for t in tools.tools)
            args={'vektor_ip_intelligence':{'ip':'192.0.2.5'},'vektor_compare_periods':{'start':(datetime.now(timezone.utc)-timedelta(days=1)).isoformat(),'end':stamp()}}
            result={}
            for name in names:
                r=await session.call_tool(name,args.get(name,{}));assert not r.isError,name
                data=getattr(r,'structuredContent',None)
                if data is None:
                    data=json.loads(next(x.text for x in r.content if getattr(x,'type',None)=='text'))
                if isinstance(data,dict) and set(data)=={'result'}:data=data['result']
                assert isinstance(data,dict),name
                if name=='vektor_overview':assert data['data']['period']['operations']==3
                if name=='vektor_search_events':assert len(data['data']['items'])==3
                if name=='vektor_geo_overview':assert data['data']['summary']['operations']==3
                if name=='vektor_compare_periods':assert data['current']['data']['period']['operations']==3 and data['previous']['data']['period']['operations']==0
                if name=='vektor_security_report':assert data['overview']['data']['period']['operations']==3
                result[name]='PASS' 
            invalid=await session.call_tool('vektor_ip_intelligence',{'ip':'invalid'});assert invalid.isError
            return {'server':handshake.serverInfo.name,'tools':result,'invalid_ip':'PASS'}

def run(mcp=False,browser=False):
    with tempfile.TemporaryDirectory(prefix='vektor-runtime-') as d:
        p=Path(d);root=p/'app';src=p/'records.jsonl';src.write_text(record(1));pw=secrets.token_urlsafe(18)
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        config=p/'config.json';config.write_text(json.dumps({'port':port,'sources':[{'id':'test','type':'jsonl','path':str(src)}]}))
        command=[sys.executable,'-m','vektor_dashboard']
        def cli(*args,input=None):return subprocess.run(command+['--home',str(root),*args],input=input,text=True,check=True,capture_output=True,timeout=30)
        cli('init','--config',str(config),'--password-stdin',input=pw+'\n');cli('auth-token','--name','acceptance')
        base=f'http://127.0.0.1:{port}';results={};proc=subprocess.Popen(command+['--home',str(root),'start'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=base,trust_env=False,timeout=10) as c:
                for _ in range(100):
                    try:
                        if c.get(P+'/auth/session').status_code==200:break
                    except httpx.HTTPError:time.sleep(.1)
                else:raise RuntimeError('Local HTTP unavailable')
                assert c.get(P+'/events').status_code==401
                assert c.post(P+'/auth/login',json={'password':pw,'username':'admin'}).status_code==200
                assert c.get('/').status_code==200 and c.get('/assets/app.js').status_code==200
                assert c.get(P+'/overview').json()['data']['period']['operations']==1
                assert c.get(P+'/geo/status').json()['data']['available'] is False
                with c.stream('GET',P+'/stream/events') as stream:
                    assert stream.status_code==200
                    frame={};start=None;cursor=None
                    for line in stream.iter_lines():
                        if ': ' in line:
                            k,v=line.split(': ',1);frame[k]=v
                        if line:continue
                        if frame.get('event')=='ready':
                            start=time.monotonic()
                            with src.open('a') as f:f.write(record(2))
                        elif frame.get('event')=='observation':
                            row=json.loads(frame['data']);assert row['source_id']=='test';cursor=frame['id'];assert start is not None;results['sse_latency_seconds']=round(time.monotonic()-start,3);break
                        frame={}
                    assert cursor
                # Reconnect using a committed cursor; new row appended before connection must replay, not animate.
                with src.open('a') as f:f.write(record(3))
                for _ in range(50):
                    if c.get(P+'/overview').json()['data']['period']['operations']==3:break
                    time.sleep(.2)
                else:raise AssertionError('Collector did not commit third event')
                with c.stream('GET',P+'/stream/events',headers={'Last-Event-ID':cursor}) as stream:
                    for line in stream.iter_lines():
                        if line.startswith('data: ') and '"source_id"' in line:
                            assert json.loads(line[6:])['fresh'] is False;break
                    else:raise AssertionError('Replay missing')
                results['http']='PASS';results['sse_resume']='PASS';results['geoip_absent']='PASS'
                if mcp:results['mcp']=asyncio.run(asyncio.wait_for(mcp_check(command,root,'acceptance'),60))
                token=(root/'mcp-acceptance.token').read_text().strip();headers={'Authorization':'Bearer '+token}
                assert c.get(P+'/events',headers=headers).status_code==200
                cli('auth-token-revoke','acceptance');assert c.get(P+'/events',headers=headers).status_code==401
                results['token_live_revocation']='PASS'
                if browser:
                    from playwright.sync_api import sync_playwright, expect
                    with sync_playwright() as playwright:
                        kw={'executable_path':'/usr/bin/chromium'} if Path('/usr/bin/chromium').exists() else {}
                        b=playwright.chromium.launch(headless=True,**kw);page=b.new_page(viewport={'width':1440,'height':900});errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
                        page.goto(base);page.locator('#login-password').fill(pw);page.locator('#login-form button').click();expect(page.locator("#kpi-operations")).to_have_text("3",timeout=30000);assert not errors,errors;b.close();results['browser_http']='PASS'
        finally:
            proc.terminate()
            try:proc.wait(timeout=15)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        return results
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--mcp',action='store_true');p.add_argument('--browser',action='store_true');a=p.parse_args();print(json.dumps(run(a.mcp,a.browser),indent=2))
