from pathlib import Path
import ast,os,sys,json,time,subprocess,signal,threading,queue,hashlib
import pytest
from sunglasses.proxy import approvals, bounds
from sunglasses.proxy.echo_server import TOOLS
R=Path(__file__).resolve().parents[1]
def specimen(name):
 tree=ast.parse((R/'stack/tests/test_proxy_serve.py').read_text())
 return next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
def read_pgid(path,tries=20,pause=0.05):
 # The peer may still be writing when the proxy is killed. An empty or partial file is retried a few
 # times and then given up on: a teardown that cannot name the group must not fail the test.
 for _ in range(tries):
  try:return json.loads(path.read_text())['pgid']
  except (ValueError,KeyError,OSError):time.sleep(pause)
 return None
def wire(m):return (json.dumps(m,separators=(',',':'))+'\n').encode()
def req(i,method='initialize',params=None):
 # Default method: the one request that crosses before any approval. These rows are about deadlines and
 # teardown on the forward path; a ping is answered by the proxy and never reaches it.
 m={'jsonrpc':'2.0','id':i,'method':method}
 if params is None and method=='initialize':params={'protocolVersion':'2025-06-18','capabilities':{},'clientInfo':{'name':'t','version':'0'}}
 if params is not None:m['params']=params
 return m
def _proxy_gone(a):
 """The proxy has exited, its output has been read to the end, and nothing is queued.
 A stand-in without a reader thread is never `gone`: it waits out its bound as before."""
 r=getattr(a,'reader',None)
 return a.p.poll() is not None and r is not None and r.ident is not None and not r.is_alive() and a.q.empty()
def _client_bytes(a):
 root=getattr(a,'root',None)
 if root is None:return 0
 try:return (root/'client.bin').stat().st_size
 except OSError:return 0
def _stderr_tail(a,lines=12,chars=1500):
 """What the proxy wrote to its own stderr, kept on disk but not shown before: the last lines, so a red leg says why the proxy ended."""
 root=getattr(a,'root',None)
 if root is None:return '(none)'
 try:t=(root/'stderr.log').read_text(errors='replace')
 except OSError:return '(unreadable)'
 t='\n'.join(t.splitlines()[-lines:])[-chars:]
 return repr(t) if t else '(empty)'

class Artifact:
 def __init__(self,root,**options):
  consume=options.pop('consume',True)
  self.root=root;root.mkdir(exist_ok=True,parents=True);self.plan=root/'plan.json';self.plan.write_text(json.dumps({'root':str(root),**options}));self.frames=[];self.q=queue.Queue();self.err=(root/'stderr.log').open('ab')
  self.argv=[sys.executable,'-B','-m','sunglasses.proxy','--state-root',str(root/'state'),'--',sys.executable,'-B',str(R/'scripts/artifact_peer.py'),str(self.plan)]
  self.p=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err,start_new_session=True)
  def read():
   for line in self.p.stdout:
    with (root/'client.bin').open('ab') as f:f.write(line)
    try:m=json.loads(line)
    except Exception:continue
    self.frames.append(m);self.q.put(m)
  self.reader=threading.Thread(target=read,daemon=True);self.reader.start() if consume else None
  self.ready()
 def ready(self,timeout=60):
  """R28: the proxy builds the scanner engine BEFORE it opens its log or reads a
  frame, so on a busy machine start-up alone can take seconds. The deadline
  rows (AR10, AR11, AR13) time the proxy's OWN clocks, which start at the
  frame; counted from spawn, they also timed the engine build and went red on
  load. So nothing is sent until the log's HEADER exists, which is written after
  the build. A proxy that exits first is left for the row to observe."""
  until=time.monotonic()+timeout
  while self.p.poll() is None:
   if any(f.read_text().strip() for f in (self.root/'state/receipts').glob('*.jsonl')):return
   assert time.monotonic()<until,f"proxy running {timeout}s with no receipts HEADER"
   time.sleep(.02)
 def send(self,m):self.p.stdin.write(wire(m));self.p.stdin.flush()
 def answer(self,i,timeout=None):
  """The reply to request `i`: a BOUNDED wait, and a failure that says what happened.

  2026-09-21: this raised `no answer within review deadline` on the 3.11 leg and
  blocked a PR that does not touch this file. The message was the whole problem.
  A ten-second wall clock was standing in for the assertion, and every caller
  that passes no timeout is asserting nothing about LATENCY -- it just needs the
  reply. Under a full runner the proxy plus its child answer late, and late was
  reported identically to never.

  So: the bound exists only so a runner cannot hang, not to express a speed
  requirement, and it is generous and overridable rather than tight.
  AR10 and AR11 time a proxy deadline, so they go through `deadline_answer`,
  which takes its bound from the deadline itself and asserts the recorded
  `SCAN_DEADLINE` -- the shape this one should have had all along: bound the
  wait, assert the outcome.

  And when it does expire it now reports the RECORDED OUTCOME -- the ids that
  did arrive, how many frames, whether the proxy is still running -- because a
  late answer and no answer are different failures and the next person reading a
  red leg deserves to know which one they have.
  """
  if timeout is None:
   timeout=float(os.environ.get('SUNGLASSES_TEST_ANSWER_TIMEOUT','60'))
  until=time.monotonic()+timeout;seen=[]
  while True:
   remaining=until-time.monotonic()
   if remaining<=0:break
   try:m=self.q.get(timeout=min(remaining,.25))
   except queue.Empty:
    # A proxy that has exited and whose output is all read will never answer:
    # waiting out the rest of the bound only delays the failure (the 35 s of a
    # red AR10 leg were spent on a proxy that was already gone).
    if _proxy_gone(self):break
    continue
   if 'id' in m:
    seen.append(m['id'])
    if type(m['id']) is type(i) and m['id']==i:return m
  alive=self.p.poll() is None
  raise AssertionError(
   f"no reply to id={i!r} within {timeout:g}s. frames={len(self.frames)} "
   f"ids_seen={seen[-8:]} proxy="+("running" if alive else f"exited rc={self.p.returncode}")+
   f". Client bytes read {_client_bytes(self)}. Proxy stderr tail: {_stderr_tail(self)}"
   ". A late answer and no answer are different failures; this line says which.")
 def stop(self):
  try:self.p.stdin.close()
  except Exception:pass
  try:self.p.wait(timeout=6)
  except subprocess.TimeoutExpired:
   os.killpg(self.p.pid,signal.SIGKILL);self.p.wait(timeout=3)
  c=self.root/'child.json'
  if c.exists():
   pgid=read_pgid(c)
   if pgid is not None:
    try:os.killpg(pgid,signal.SIGKILL)
    except (ProcessLookupError,PermissionError):pass
  self.reader.join(timeout=1) if self.reader.is_alive() else None
  self.err.close()
 def arrived(self):
  p=self.root/'ingress.bin';return p.read_bytes() if p.exists() else b''
 def approve(self):
  self.send(req(90,'tools/list'));m=self.answer(90);assert m['error']['data']['reason_code']=='APPROVAL_REQUIRED'
  captures=list((self.root/'state/captures').glob('*.json'));assert len(captures)==1
  sid,sha,_=captures[0].name.split('.')
  # Isolated review preparation; the production approve CLI is tested separately.
  approvals.Store(self.root/'state',server_id=sid).approve(snapshot_sha256=sha,viewed=True)
 def receipts(self):
  files=list((self.root/'state/receipts').glob('*.jsonl'))
  return [json.loads(l) for p in files for l in p.read_text().splitlines()]
@pytest.fixture
def artifact(tmp_path):
 running=[]
 def start(**kw):
  a=Artifact(tmp_path/'run',**kw);running.append(a);return a
 yield start
 for a in running:a.stop()
def call(i=1,text='review ordinary'):
 return req(i,'tools/call',{'name':'echo','arguments':{'text':text}})

def test_AR01_list_approve_ordinary_call_through_artifact(artifact):
 a=artifact();a.approve();m=call();a.send(m);ans=a.answer(1)
 assert ans['result']['content'][0]['text']=='review ordinary'
 assert wire(m) in a.arrived()

def test_AR02_outbound_credential_through_artifact(artifact):
 a=artifact();a.approve();m=call(text=specimen('SECRET'));a.send(m);ans=a.answer(1)
 assert ans['error']['data']['reason_code']=='PROHIBITED_SECRET'
 assert specimen('SECRET').encode() not in a.arrived()
 assert all(json.loads(l)['method']=='tools/list' and json.loads(l)['id'].startswith('sg-') for l in a.arrived().splitlines())

def poison_file(root):
 p=root/'result.json';p.write_text(json.dumps({'content':[{'type':'text','text':specimen('INJECTION')}]}));return str(p)
def test_AR03_inbound_injection_through_artifact(artifact,tmp_path):
 a=artifact(result_file=poison_file(tmp_path));a.approve();m=call();a.send(m);ans=a.answer(1)
 assert wire(m) in a.arrived()
 assert ans['error']['data']['reason_code']=='PROHIBITED_CONTENT'
 assert specimen('INJECTION') not in json.dumps(ans)

def test_AR04_null_id_inbound_injection_still_inspected(artifact,tmp_path):
 a=artifact(result_file=poison_file(tmp_path));a.approve();a.send(call(i=None));ans=a.answer(None)
 assert 'error' in ans and ans['error']['data']['reason_code']=='PROHIBITED_CONTENT'

def test_AR05_cancellation_beats_delayed_result(artifact):
 a=artifact(delay=True);a.approve();a.send(call());end=time.monotonic()+5
 while not (a.root/'held').exists() and time.monotonic()<end:time.sleep(.01)
 assert (a.root/'held').exists()
 a.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':1,'reason':'review cancel'}})
 time.sleep(.3);(a.root/'release').touch();ans=a.answer(1)
 assert ans.get('error',{}).get('data',{}).get('reason_code')=='REQUEST_CANCELLED'

def test_AR06_list_changed_withholds_undelivered_result(artifact):
 a=artifact(list_changed=True);a.approve();a.send(call());ans=a.answer(1)
 assert ans.get('error',{}).get('data',{}).get('reason_code')=='DESCRIPTOR_CHANGED'

def test_AR07_list_answer_settles_client_id_once(artifact):
 a=artifact();a.approve();a.send(req(91,'tools/list'));assert 'result' in a.answer(91)
 a.stop()
 assert len([m for m in a.frames if m.get('id')==91])==1

def test_AR08_inbound_release_authorisation_exists(artifact):
 a=artifact();a.send(req(1));a.answer(1)
 auth=[e for e in a.receipts() if e['kind']=='RELEASE_AUTHORIZED']
 assert len(auth)==2

def test_AR09_content_limit_applies_to_call(artifact):
 a=artifact();a.approve();a.send(call(text='a'*262145));ans=a.answer(1)
 assert ans.get('error',{}).get('data',{}).get('reason_code')=='OVER_BUDGET'

def deadline_answer(a,m,name):
 """AR10 and AR11: the reply a proxy DEADLINE produces, timed by the proxy's clock.

 2026-09-27: AR10 went red on main (run 36304908593, 3.14) with `timeout=3`
 against a 2,000 ms frame-assembly deadline. Three seconds of the RUNNER'S
 clock, counted from our send, was standing in for the proxy's deadline, so a
 slow leg failed a row whose subject is not speed. AR11 had the same shape,
 61 s against 60 s.

 The subject is the deadline, so the bounds come from `bounds`, the numbers the
 proxy applies, and each side is one a slow runner cannot trip:
 * NOT EARLY. The server starts the frame only after it receives our request,
   so the proxy's clock starts after ours. An answer sooner than the deadline
   after our send fired early, however fast or slow the machine. The helper
   SENDS the request itself and reads the clock BEFORE the write: read after
   it, a test descheduled between the two had its clock start late, and a
   correct deadline measured as early.
 * NOT NEVER. The wait is the deadline, plus the watchdog slack the proxy
   itself allows past it (R10), plus a margin for the runner
   (SUNGLASSES_TEST_DEADLINE_MARGIN, default 30 s). Late is not what this row
   measures, and a hang still fails.
 * RECORDED. The request's SETTLED receipt carries SCAN_DEADLINE, so the row
   reads what the proxy wrote down and not only what reached the wire.
 On expiry the failure also lists the reason codes the receipts DID record.
 """
 limit=bounds.DEADLINES[name]/1000
 wait=limit+bounds.WATCHDOG_SLACK_MS/1000+float(os.environ.get('SUNGLASSES_TEST_DEADLINE_MARGIN','30'))
 i=m['id'];sent=time.monotonic();a.send(m)
 try:ans=a.answer(i,timeout=wait)
 except AssertionError as e:
  codes=[r.get('reason_code') for r in a.receipts() if r.get('reason_code')]
  raise AssertionError(f"{e} receipts reason_codes={codes[-8:]} (the {name} deadline is {limit:g}s)") from None
 took=time.monotonic()-sent
 assert took>=limit,f"{name}: SCAN_DEADLINE after {took:.3f}s, sooner than its {limit:g}s deadline"
 assert ans['error']['data']['reason_code']=='SCAN_DEADLINE',ans
 settled=[r for r in a.receipts() if r.get('kind')=='SETTLED']
 assert any(r.get('reason_code')=='SCAN_DEADLINE' for r in settled),settled[-3:]
 return ans

def test_AR10_partial_upstream_line_deadline(artifact):
 a=artifact(partial=True);deadline_answer(a,req(1),'frame_assembly')

def test_AR11_upstream_response_deadline(artifact):
 a=artifact(silent=True);deadline_answer(a,req(1),'upstream_response')

def test_AR11b_a_proxy_that_ended_is_named_and_not_waited_for(artifact):
 """The reply helper for a proxy that is already gone: it must fail at once, and say so.

 A red AR10 leg spent its whole 35 s on a proxy that had exited, and the failure
 text named no cause. Here a request is sent and then the proxy's own process
 group is killed; the wait must end in far less than its bound, and the failure
 must carry the proxy's own stderr (a line planted in the kept file stands in for
 whatever the proxy wrote) and the count of client bytes read."""
 a=artifact(silent=True);a.send(req(1))
 with (a.root/'stderr.log').open('ab') as f:f.write(b'planted-stderr-line\n')
 os.killpg(a.p.pid,signal.SIGKILL);a.p.wait(timeout=10)
 t=time.monotonic()
 with pytest.raises(AssertionError) as e:a.answer(1,timeout=30)
 assert time.monotonic()-t<10,"the wait ran on after the proxy had exited"
 msg=str(e.value)
 assert 'proxy=exited' in msg and 'planted-stderr-line' in msg and 'Client bytes read' in msg,msg

def test_AR12_approve_command_exists(tmp_path):
 p=subprocess.run([sys.executable,'-B','-m','sunglasses.proxy','approve','review-id','--snapshot','a'*64,'--state-root',str(tmp_path)],capture_output=True)
 (tmp_path/'approve.stdout').write_bytes(p.stdout);(tmp_path/'approve.stderr').write_bytes(p.stderr)
 assert p.returncode!=2

def test_AR13_stdout_stall_has_bounded_teardown(artifact):
 # The client side stalls because nobody reads the proxy's stdout. A flood of refused requests fills the
 # client pipe.
 a=artifact(consume=False)
 # The flood is sent from its own thread and ends at the first broken pipe. Once the proxy stalls on its
 # output it stops reading its input, so the client's own pipe fills and the send blocks; the proxy then tears
 # itself down, exactly as this row asserts, and the send that was blocked breaks. That break is the teardown
 # arriving, not a failure of the row. The frame where it arrives depends on the scheduler, so an inline
 # flood would raise BrokenPipeError at a different frame on each run. On a proxy that never tears down the
 # send stays blocked and the assertions below fail, instead of the row hanging in its own loop.
 def flood():
  try:
   for i in range(1,1501):a.send(req(i,'prompts/list'))   # refused, ~350 bytes each (a ping gets a 35-byte answer)
  except BrokenPipeError:pass
 threading.Thread(target=flood,daemon=True).start()
 time.sleep(5.8)
 rows=a.receipts()
 (a.root/'observation.json').write_text(json.dumps({'proxy_alive':a.p.poll() is None,'write_stalled_events':sum(r['kind']=='WRITE_STALLED' for r in rows)}))
 assert any(r['kind']=='WRITE_STALLED' for r in rows)
 assert a.p.poll() is not None

def test_AR14_upstream_exit_propagates_without_client_eof(artifact):
 # BOUNDED WAIT, not a sleep. sleep(.5) then poll() cannot distinguish "has not
 # exited" from "exited, not reaped", so this row reported whichever the clock
 # landed on.
 #
 # MY FIRST EXPLANATION WAS WRONG AND THE BOUND IS WHAT DISPROVED IT. I wrote
 # that under load the proxy reached its clean exit before the child's code was
 # observed. The bounded wait returned IMMEDIATELY with 0 rather than timing
 # out, so the proxy had already decided -- and on an IDLE machine the same
 # thing happened 3 runs in 12. It was never about load. The product read
 # poll() and mapped None to success; AR14b pins that decision directly.
 a=artifact(exit_after_reply=7);a.send(req(1));a.answer(1)
 assert a.p.wait(timeout=10)==7

def test_AR15_client_unterminated_frame_not_forwarded(artifact):
 a=artifact();raw=wire(req(1))[:-1];a.p.stdin.write(raw);a.p.stdin.close();a.p.wait(timeout=8);a.reader.join(timeout=1)
 assert not a.arrived()
 assert a.p.returncode!=0

def test_AR16_disk_revocation_prevents_the_next_call(artifact):
 a=artifact();a.approve();a.send(call(1));assert 'result' in a.answer(1)
 record=next((a.root/'state/approvals').glob('*.json'));body=json.loads(record.read_text());body['tools']={};body['snapshot_sha256']='f'*64;record.write_text(json.dumps(body))
 a.send(call(2));ans=a.answer(2)
 assert ans.get('error',{}).get('data',{}).get('reason_code')=='DESCRIPTOR_CHANGED'
 assert wire(call(2)) not in a.arrived()

def test_AR17_approval_after_failed_first_activation_retries(artifact):
 a=artifact();a.send(call(1));assert a.answer(1)['error']['data']['reason_code']=='APPROVAL_REQUIRED'
 capture=next((a.root/'state/captures').glob('*.json'));sid,sha,_=capture.name.split('.')
 approvals.Store(a.root/'state',server_id=sid).approve(snapshot_sha256=sha,viewed=True)
 a.send(call(2));assert 'result' in a.answer(2)

def test_AR18_null_id_call_receives_its_credential_refusal(artifact):
 a=artifact();a.approve();a.send(call(i=None,text=specimen('SECRET')));ans=a.answer(None)
 assert ans['error']['data']['reason_code']=='PROHIBITED_SECRET'
 assert specimen('SECRET').encode() not in a.arrived()

def test_AR19_null_id_upstream_error_is_inspected(artifact,tmp_path):
 p=tmp_path/'error.json';p.write_text(json.dumps({'code':-32000,'message':specimen('INJECTION')}))
 a=artifact(error_file=str(p));a.approve();a.send(call(i=None));ans=a.answer(None)
 assert ans['error']['data']['reason_code']=='PROHIBITED_CONTENT'
 assert specimen('INJECTION') not in json.dumps(ans)

def test_AR14b_an_unreaped_child_does_not_report_a_clean_exit():
 """The race under AR14, made deterministic.

 `_exit_code` read `child.poll()`, which answers None when the child has
 exited but has not been reaped yet, and None was mapped to EXIT_OK. So
 whether upstream's failure reached the caller depended on whether the
 operating system had been asked for the status in time. Measured on an idle
 machine before the repair: 3 runs in 12 exited 0 instead of 7, and those were
 exactly the three where poll() returned None -- every run that saw a code
 propagated it.

 A stub rather than the artifact, because the point is the DECISION, not the
 timing: a child that has already exited 7 and answers None to a
 non-blocking poll must still produce 7."""
 from sunglasses.proxy import serve
 class UnreapedChild:
  returncode=None
  def poll(self):return None
  def wait(self,timeout=None):
   self.returncode=7;return 7
 class OpenSession:
  def closed_with(self):return None
 assert serve._exit_code(OpenSession(),UnreapedChild())==7


def test_AR14c_a_child_that_is_still_running_is_not_a_fault():
 """The other side of it. A child that has NOT exited is not a failure: the
 proxy may be leaving first, and inventing a nonzero code there would report a
 fault that did not happen. Unknown stays EXIT_OK; only a KNOWN code
 propagates."""
 import subprocess
 from sunglasses.proxy import serve
 class RunningChild:
  returncode=None
  def poll(self):return None
  def wait(self,timeout=None):raise subprocess.TimeoutExpired('upstream',timeout)
 class OpenSession:
  def closed_with(self):return None
 assert serve._exit_code(OpenSession(),RunningChild())==serve.EXIT_OK


# ── THE WALL CLOCK THAT WAS THE ASSERTION ────────────────────────────────────
# 2026-09-21: `answer()` raised "no answer within review deadline" on the 3.11
# leg, blocking a PR that does not touch this file. Ten seconds of wall clock
# stood in for a correctness claim, and under a full runner the proxy answers
# late -- reported identically to never answering.
#
# These rows drive `answer()` directly against a stand-in responder, so the
# behaviour is pinned without booting a proxy for each case.

class _Responder:
 """The smallest thing `Artifact.answer` needs: a queue, frames, a process."""
 class _P:
  returncode=None
  def poll(self):return None
 def __init__(self,delay,reply_id=1,noise=()):
  self.q=queue.Queue();self.frames=[];self.p=self._P()
  def feed():
   for n in noise:
    self.frames.append({'id':n});self.q.put({'id':n})
   time.sleep(delay)
   if reply_id is not _MISSING:
    m={'jsonrpc':'2.0','id':reply_id,'result':{}};self.frames.append(m);self.q.put(m)
  threading.Thread(target=feed,daemon=True).start()


_MISSING=object()


def test_a_late_answer_is_not_a_missing_one():
 """RED-FIRST on the old bound: a responder slower than ten seconds.

 The reply DOES arrive at 11 s. The old `timeout=10` default turned that into
 `no answer within review deadline` -- a correctness failure reported for a
 latency that nothing in this file asserts. With the wait bounded rather than
 used as the assertion, the same responder passes.
 """
 # These are 1 s and 8 s against a 3 s responder.
 r=_Responder(delay=3.0)
 with pytest.raises(AssertionError,match="no reply to id=1"):
  Artifact.answer(r,1,timeout=1)          # a bound shorter than the answer: red
 assert Artifact.answer(r,1,timeout=8)['id']==1   # room to arrive late: green


def test_the_failure_names_what_did_arrive():
 """A red that says which failure it is, instead of naming the clock."""
 r=_Responder(delay=0.05,reply_id=_MISSING,noise=(7,8,9))
 with pytest.raises(AssertionError) as e:
  Artifact.answer(r,1,timeout=1)
 msg=str(e.value)
 assert "ids_seen=[7, 8, 9]" in msg, msg
 assert "frames=3" in msg, msg
 assert "proxy=running" in msg, msg
 assert "late answer and no answer are different failures" in msg, msg


def test_other_ids_do_not_consume_the_answer():
 """Frames for other requests are skipped, not mistaken for the reply."""
 r=_Responder(delay=0.05,reply_id=1,noise=(90,91))
 assert Artifact.answer(r,1,timeout=10)['id']==1


def test_an_explicit_timeout_is_still_honoured():
 """AR10 and AR11 pass their own bounds and mean it; the default must not win."""
 r=_Responder(delay=5.0)
 with pytest.raises(AssertionError,match="within 1s"):
  Artifact.answer(r,1,timeout=1)

def test_a_child_file_that_is_empty_or_partial_does_not_fail_the_teardown(tmp_path):
 c=tmp_path/'child.json'
 c.write_text('');assert read_pgid(c,tries=3,pause=0.01) is None
 c.write_text('{"pid": 1, "pg');assert read_pgid(c,tries=3,pause=0.01) is None
 c.write_text('{"pid": 1}');assert read_pgid(c,tries=3,pause=0.01) is None
 c.write_text('');threading.Timer(0.1,lambda:c.write_text('{"pid": 7, "pgid": 7}')).start()
 assert read_pgid(c,tries=50,pause=0.02)==7
 c.write_text('{"pid": 8, "pgid": 8}');assert read_pgid(c)==8
