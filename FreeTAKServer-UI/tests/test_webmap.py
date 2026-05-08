def test_webmap_prefers_public_url(user_client):
    app = user_client.application
    app.config['WEBMAPURL'] = 'https://fts.hrafngrima.com/tak-map'
    r = user_client.get('/webmap')
    assert r.status_code == 200
    assert b'src="https://fts.hrafngrima.com/tak-map"' in r.data


def test_webmap_falls_back_to_host_port(user_client):
    app = user_client.application
    app.config['WEBMAPURL'] = ''
    app.config['WEBMAPPROTOCOL'] = 'http'
    app.config['WEBMAPIP'] = '10.10.20.50'
    app.config['WEBMAPPORT'] = 8000
    r = user_client.get('/webmap')
    assert r.status_code == 200
    assert b'src="http://10.10.20.50:8000/tak-map"' in r.data
