"""Authorization modes reuse shared proof contracts and frozen HTTP execution."""
import hashlib
import asyncio
import math
import time
from urllib.parse import urlsplit
from .authz import MAX_AUTHZ_ROUTES, _normalized_routes, AuthzVerificationContractError
from .authz_surface import PrincipalProbe, RouteComparison, boundary_established, bfla_finding
from .http import execute_bound_http_request
# Keyed (HMAC), not scrypt: six probes per route within the call's reserved wall.
try:
    from capabilities.secret_material import keyed_body_digest
except ModuleNotFoundError:  # package import layout
    from api.capabilities.secret_material import keyed_body_digest
try:
    from scanner_tools.url_redaction import redact_url
except ModuleNotFoundError:
    from scanner.scanner_tools.url_redaction import redact_url


def _route_method(route_spec, *, allow_state_changing=False):
    if not allow_state_changing:
        return 'GET'
    if isinstance(route_spec, dict):
        return str(route_spec.get('method') or 'GET').upper()
    text = str(route_spec or '').strip()
    if ' ' in text:
        prefix, _ = text.split(' ', 1)
        if prefix.upper() in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'}:
            return prefix.upper()
    return 'GET'


def authz_call_budget(values):
    if values.get('mode','object') == 'function':
        # As many routes as the capability's schema accepts (it refused more than 10 of the 50).
        # Six requests a route; the wall grows with them past the first ten.
        if not 1<=len(values['routes'])<=MAX_AUTHZ_ROUTES:
            raise ValueError(f'Function authorization checks accept 1 to {MAX_AUTHZ_ROUTES} routes')
        budget = {'http_requests':6*len(values['routes']),
                  'tool_wall_seconds':max(60,6*len(values['routes']))}
        if values.get('allow_state_changing') is True:
            write_routes = sum(
                1 for item in values['routes']
                if _route_method(item, allow_state_changing=True) in {'POST', 'PUT', 'PATCH', 'DELETE'}
            )
            if write_routes > 0:
                budget['state_changing_requests'] = 6 * write_routes
        return budget
    if values.get('mode') == 'planted_object':
        # The creator's read, the other's listing, the other's two reads, one anonymous read.
        if len(values.get('routes') or ()) != 2:
            raise ValueError('planted_object takes two routes: the object, then its collection listing')
        return {'http_requests':5,'tool_wall_seconds':60}
    return {'http_requests':4,'tool_wall_seconds':60}


async def verify_function_authorization(base_url,routes,*,target,primary_headers,
                                        secondary_headers,transaction_recorder=None,
                                        allow_state_changing=False,json_body=None):
    normalized=_normalized_routes(base_url,routes,target=target,allow_state_changing=allow_state_changing)
    if len(normalized)!=len(routes) or not 1<=len(normalized)<=MAX_AUTHZ_ROUTES:
        kind = 'bound HTTP' if allow_state_changing else 'bound GET'
        raise AuthzVerificationContractError(f'Function comparison requires 1 to {MAX_AUTHZ_ROUTES} {kind} routes')
    if not primary_headers or not secondary_headers or dict(primary_headers)==dict(secondary_headers):
        raise AuthzVerificationContractError('Function comparison requires two distinct authenticated principals')
    started=time.monotonic()
    wall_seconds=authz_call_budget({'mode':'function','routes':routes,'allow_state_changing':allow_state_changing})['tool_wall_seconds']-5
    attempted=0
    write_attempted=0
    comparisons=[]
    observations=[]
    incomplete=False
    async def send(route_spec,slot,headers):
        nonlocal attempted, write_attempted
        method = 'GET'
        url = route_spec
        if allow_state_changing and ' ' in route_spec:
            prefix, remainder = route_spec.split(' ', 1)
            if prefix.upper() in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'}:
                method, url = prefix.upper(), remainder
        parsed=urlsplit(url)
        origin=parsed.scheme+'://'+parsed.netloc
        path=parsed.path+('?' + parsed.query if parsed.query else '')
        captured=[];archive={}
        def record(value):
            archive.update(value)
            if transaction_recorder: transaction_recorder(value)
        remaining=wall_seconds-(time.monotonic()-started)
        if remaining<=0:
            return PrincipalProbe(0,'',0,False,True)
        is_write = method in {'POST', 'PUT', 'PATCH', 'DELETE'}
        req_args = {'method': method, 'path': path, 'follow_redirects': False}
        if is_write and json_body is not None:
            req_args['json_body'] = json_body
        try:
            result=await asyncio.wait_for(execute_bound_http_request(origin,req_args,
                target=target,allow_write=bool(allow_state_changing and is_write),trusted_headers=headers,principal_slot=slot,
                selected_headers=['content-type'],timeout_seconds=min(8,remaining),
                private_response_sink=captured.append,transaction_recorder=record),timeout=remaining)
        except TimeoutError:
            attempted+=1  # An in-flight request is uncertain, never refunded.
            if is_write:
                write_attempted+=1
            return PrincipalProbe(0,'',0,False,True)
        if not result.get('ok') and str(result.get('error') or '').startswith('scope:'):
            raise AuthzVerificationContractError('Function comparison left its frozen target')
        sent = int(isinstance(result.get('request'),dict))
        attempted+=sent
        if is_write:
            write_attempted+=sent
        if not captured:
            return PrincipalProbe(0,'',0,False,True)
        response=captured[0];body=response.body()
        complete=archive.get('response_digest_scope')=='complete' and archive.get('response_body_truncated') is False
        content_type={key.lower():value for key,value in response.headers().items()}.get('content-type','').split(';')[0]
        return PrincipalProbe(response.status_code,keyed_body_digest(body),len(body),
            content_type=='application/json' or content_type.endswith('+json'),
            not result.get('ok') or not complete)
    role_comparisons=[]
    for url in normalized:
        probes={slot:[] for slot in ('anonymous','primary','secondary')}
        for _ in range(2):
            for slot,headers in (('anonymous',{}),('primary',primary_headers),('secondary',secondary_headers)):
                probes[slot].append(await send(url,slot,headers))
        identifier=hashlib.sha256(url.encode()).hexdigest()
        comparisons.append(RouteComparison(identifier,redact_url(url),tuple(probes['anonymous']),tuple(probes['primary'])))
        role_comparisons.append(RouteComparison(identifier,redact_url(url),tuple(probes['secondary']),tuple(probes['primary'])))
        observations.append({'kind':'authorization_matrix_observation','mode':'function',
            'url':redact_url(url),'principal_contexts_distinct':True,'proof_state':'observation_only',
            'principals':{slot:[{'status':p.status,'body_sha256':p.body_sha256,'body_len':p.body_len,
                'complete':not p.error} for p in values] for slot,values in probes.items()},
            'entitlement_inferred':False,'secret_values_visible':False})
        incomplete = incomplete or any(p.error for values in probes.values() for p in values)
        if time.monotonic()-started>=wall_seconds:
            break
    seen_bfla=set()
    for comparison_kind, rows in (('anonymous_vs_primary', comparisons), ('secondary_vs_primary', role_comparisons)):
        if boundary_established(rows):
            for row in rows:
                if (value:=bfla_finding(row)) is not None and (comparison_kind, row.route_id) not in seen_bfla:
                    seen_bfla.add((comparison_kind, row.route_id))
                    lead = dict(value)
                    if comparison_kind == 'secondary_vs_primary':
                        lead.pop('anonymous_status', None)
                        lead.update({
                            'proof_contract': 'authz_surface_secondary_access_lead/v1',
                            'technique': 'secondary_equals_primary_repeated',
                            'secondary_status': value.get('anonymous_status'),
                            'principal_slot': 'secondary',
                        })
                    # Equivalence proves access, not the application's intended role
                    # policy. Keep this a lead, as the shared Scan finalizer does.
                    observations.append({**lead,'kind':'authorization_matrix_observation',
                        'mode':'function','comparison':comparison_kind,
                        'proof_state':'observation_only','finding_verdict':'suspected',
                        'entitlement_inferred':False})
    consumed = {'http_requests':attempted,'tool_wall_seconds':math.ceil(time.monotonic()-started)}
    if write_attempted > 0:
        consumed['state_changing_requests'] = write_attempted
    return {'ok':True,'status':'partial' if incomplete or len(comparisons)!=len(normalized) else 'success','observations':observations,
        'coverage_gaps':['Function comparisons incomplete'] if incomplete or len(comparisons)!=len(normalized) else [],
        'budget_consumed':consumed}
