"""Example: CSV observation id,timestamp,source_ip. Trusted local extension."""
import csv

def parse(raw:bytes):
    row=next(csv.reader([raw.decode('utf-8').strip()]))
    if len(row)!=3:raise ValueError('Expected id,timestamp,source_ip')
    return {'schema_version':'1.0','event_id':row[0],'processed_at':row[1],'source_ip':row[2],'categories':[],'finding_count':0,'sanitized_path':'[CSV observation]'}
