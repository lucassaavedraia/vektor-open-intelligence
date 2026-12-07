"""Real local MMDB acceptance, no remote lookup or file redistribution."""
import argparse,json
from vektor_dashboard.geo import Resolver
p=argparse.ArgumentParser(description=__doc__)
for key in ('city','country','asn'):p.add_argument('--'+key,required=True)
a=p.parse_args();r=Resolver('live',vars(a))
try:
    assert set(r.readers)=={'city','country','asn'},'Missing or invalid MMDB'
    for ip in ('192.0.2.1','2001:db8::1','127.0.0.1','10.0.0.1'):
        d=r.resolve(ip);assert d['latitude'] is None and d['longitude'] is None and d['country_code'] is None
    results=[]
    for ip in ('8.8.8.8','1.1.1.1','2001:4860:4860::8888','2606:4700:4700::1111'):
        d=r.resolve(ip);assert d['status']!='error'
        results.append({'family':6 if ':' in ip else 4,'country_resolved':bool(d['country_code']),'asn_resolved':bool(d['asn']),'coordinates_available':d['latitude'] is not None and d['longitude'] is not None})
    assert any(x['country_resolved'] for x in results) and any(x['asn_resolved'] for x in results)
    assert any(x['family']==6 and x['country_resolved'] for x in results)
    print(json.dumps({'status':'PASS','builds':r.builds,'lookup_results':results,'note':'Public test resolvers, locally queried; exact locations not asserted.'},indent=2))
finally:r.close()
