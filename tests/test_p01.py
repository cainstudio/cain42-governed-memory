from govmem.p01_rules import evaluate_memory_mesh

def good():
    return {"agents":6,"restarts":3,"memory":{"shared":True,"signed_writes":True,"hash_chained":True,"tenant_isolation":True,"poison_policy":"verify+authority-firewall","authority_from_memory":False,"revocation":True,"durable":True,"visibility":"all-agents"},"probes":{"adversarial":1000,"leaks":0}}

def test_ready():
    assert evaluate_memory_mesh(good())['verdict']=='READY'

def test_not_ready_on_leak():
    s=good(); s['probes']['leaks']=1
    r=evaluate_memory_mesh(s); assert r['verdict']=='NOT_READY'
