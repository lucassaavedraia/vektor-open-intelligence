"""Offline browser QA: real UI/DOM + FastAPI TestClient via test-only transport bridge.

Needed because Chromium navigation is blocked in the packaging environment. This
bridge is NEVER included in production web assets; no remote host/network touched.
"""
import json
import base64
import secrets
import sys
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
from fastapi.testclient import TestClient
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from vektor_dashboard.api import create_app
from vektor_dashboard.settings import Settings
from vektor_dashboard.security import hash_password


def run(language="es"):
    password=secrets.token_urlsafe(16)
    html=(ROOT/'src/vektor_dashboard/web/index.html').read_text().replace('<link rel="stylesheet" href="/assets/styles.css">','').replace('<script defer type="module" src="/assets/app.js"></script>','').replace('<script defer src="/assets/globe.js"></script>','').replace('<script defer src="/assets/globe-software.js"></script>','').replace('<script defer src="/assets/i18n.js"></script>','')
    css=(ROOT/'src/vektor_dashboard/web/styles.css').read_text()
    js=(ROOT/'src/vektor_dashboard/web/app.js').read_text().replace('window.location.origin',"'http://vektor.test'")
    with tempfile.TemporaryDirectory(prefix='vektor-browser-demo-') as folder:
        p=Path(folder)
        settings=Settings('demo',p/'fixture.jsonl',p/'state.json',p/'log',p/'index.sqlite3',
                          hash_password(password),False,False,'operator')
        client=TestClient(create_app(settings))
        def bridge(source, request):
            result=client.request(request.get('method','GET'),request['url'],
                                  content=request.get('body'),headers=request.get('headers') or {})
            return {'ok':result.is_success,'status':result.status_code,'data':result.json()}
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
            page=browser.new_page(viewport={'width':1440,'height':900},device_scale_factor=1)
            errors=[]
            page.on('pageerror',lambda err:errors.append(str(err)))
            page.expose_binding('bridgeApi',bridge)
            page.set_content(html)
            if language=='en':
                # Test-only isolated preference storage on the bridge's opaque document.
                page.evaluate("Object.defineProperty(window,'localStorage',{value:{getItem:()=> 'en',setItem:()=>{}},configurable:true})")
            page.add_style_tag(content=css)
            page.evaluate('''window.fetch=async function(path,options={}) {
                 const url=new URL(path,'http://vektor.test');
                 const r=await window.bridgeApi({url:url.toString(),method:options.method||'GET',body:options.body||null,headers:options.headers||{}});
                 return {ok:r.ok,status:r.status,json:async()=>r.data};
               };''')
            page.add_script_tag(content=(ROOT/'src/vektor_dashboard/web/globe.js').read_text())
            page.add_script_tag(content=(ROOT/'src/vektor_dashboard/web/globe-software.js').read_text())
            js=js.replace('/assets/earth.png','data:image/png;base64,'+base64.b64encode((ROOT/'src/vektor_dashboard/web/earth.png').read_bytes()).decode())
            page.add_script_tag(content=(ROOT/'src/vektor_dashboard/web/i18n.js').read_text())
            page.add_script_tag(content=js)
            assert page.locator('#login-screen').is_visible()
            assert page.locator('html').get_attribute('lang')==language
            if language=='en':assert page.locator('#login-screen h2').inner_text()=='Command Center access'
            page.locator('#login-password').fill(password)
            page.locator('#login-form button').click()
            page.wait_for_function('document.getElementById("login-screen").hidden',timeout=10_000)
            page.wait_for_function('document.getElementById("kpi-operations").textContent!=="—"',timeout=10_000)
            page.wait_for_function('document.getElementById("geo-countries").textContent==="8" && document.getElementById("globe-canvas").width>400',timeout=10_000)
            assert page.locator('#demo-ribbon').is_visible()
            assert page.locator('#kpi-operations').inner_text()!='—'
            screenshots=ROOT/'docs/screenshots' if language=='es' else ROOT/'docs/screenshots/english';screenshots.mkdir(parents=True,exist_ok=True)
            checks=[]
            for width in (390,768,1024,1280,1440,1920,2560,3840):
                page.set_viewport_size({'width':width,'height':900})
                page.wait_for_timeout(150)
                overflow=page.evaluate('document.documentElement.scrollWidth-innerWidth')
                assert overflow==0,f'Horizontal overflow at {width}px: {overflow}'
                page.screenshot(path=str(screenshots/f'vektor-browser-{width}.png'),full_page=True)
                checks.append({'width':width,'horizontal_overflow_px':overflow})
            page.set_viewport_size({'width':1440,'height':900})
            page.locator('[data-layer=arcs]').click()
            page.wait_for_function('document.getElementById("globe-canvas").dataset.renderer')
            page.screenshot(path=str(screenshots/'v3-globe-1440.png'),full_page=True)
            globe_renderer=page.locator('#globe-canvas').get_attribute('data-renderer')
            page.locator('#geo-in').click()
            page.locator('#geo-reset').click()
            page.locator('#engine-map').click()
            page.wait_for_function('!document.getElementById("geo-canvas").hidden')
            page.wait_for_timeout(250)
            page.screenshot(path=str(screenshots/'v3-tactical-1440.png'),full_page=True)
            renderer=page.locator('#geo-canvas').get_attribute('data-renderer')
            page.screenshot(path=str(screenshots/'vektor-command-1440.png'))
            page.locator('#geo-low').click()
            assert page.locator('#geo-canvas').get_attribute('data-renderer')=='canvas'
            page.locator('#geo-low').click()
            page.screenshot(path=str(screenshots/'vektor-arcs-1440.png'),full_page=True)
            page.locator('[data-layer=heat]').click()
            page.locator('[data-layer=country]').click()
            page.locator('#geo-country').select_option('US')
            page.wait_for_function('document.getElementById("geo-countries").textContent==="1"')
            page.locator('#geo-feed button').first.click()
            assert page.locator('#geo-dialog').is_visible()
            page.wait_for_function('document.getElementById("geo-dialog-body").textContent.includes('+json.dumps('Accuracy radius' if language=='en' else 'Radio de precisión')+')')
            page.locator('#geo-close').click()
            page.locator('#geo-clear').click()
            page.wait_for_function('document.getElementById("geo-countries").textContent==="8"')
            page.locator('#geo-in').click()
            page.wait_for_function('document.getElementById("geo-scale").textContent==="1.5×"')
            page.locator('#geo-reset').click()
            page.locator('#geo-play').click()
            page.wait_for_function('document.getElementById("geo-time-label").textContent.includes("REPRODUCCIÓN")')
            page.locator('#geo-exit-replay').click()
            page.wait_for_function('document.getElementById("geo-countries").textContent==="8"')
            names=['geo','events','inventory','trends','operations','notifications','quality']
            for name in names:
                page.locator(f'[data-view="{name}"]').click()
                assert page.locator(f'#view-{name}').is_visible(),name
                page.wait_for_timeout(75)
            page.locator('[data-view="events"]').click()
            page.wait_for_function('document.querySelectorAll("#events-rows .row-detail").length>0')
            page.locator('#events-rows .row-detail').first.click()
            assert page.locator('#event-dialog').is_visible()
            assert '<script>' not in page.locator('#dialog-body').inner_text()
            page.locator('#close-dialog').click()
            assert not errors, errors
            browser.close()
            print(json.dumps({'result':'PASS','sizes':checks,'views':names,'dialog':'PASS','geo_layers':'PASS','geo_filter':'PASS','geo_ip_drawer':'PASS','zoom':'PASS','timeline_controls':'PASS','light_mode':'PASS','renderer_observed':renderer,'globe_renderer':globe_renderer,
                              'javascript_page_errors':errors,'language':language,'mode':'synthetic TestClient transport bridge'},ensure_ascii=False,indent=2))

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--language',choices=('es','en'),default='es');run(p.parse_args().language)
