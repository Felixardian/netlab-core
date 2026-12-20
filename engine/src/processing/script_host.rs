// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= script engine (rquickjs) =================

#[derive(Debug, Default)]
pub struct ScriptResult {
    pub url: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<Vec<u8>>,
    pub abort: bool,
    pub response: Option<HttpMessage>,
    pub drop: bool,
    pub injects: Vec<(String, u8, Vec<u8>)>,
}

pub struct ScriptInvocation {
    pub label: String,
    pub kind: String,
    pub source: String,
    pub argument: String,
    pub timeout_ms: i64,
    pub binary_body: bool,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub requires_body: bool,
    pub full_headers: bool,
    pub http_client: Option<ScriptHttpOptions>,
    pub storage_namespace: String,
    pub storage_key: String,
    /// Extra globals as JSON values ($cronexp, $event, $message).
    pub extra_globals: Vec<(String, serde_json::Value)>,
    /// $network snapshot from the host environment.
    pub network: serde_json::Value,
    /// Stream-script $done decoding (body/drop/abort/inject).
    pub stream: bool,
}

/// $network from the engine host environment (`script.go`).
/// The host environment carries no router, DNS or interface
/// name, so those stay null/empty (deviation in module docs).
pub fn network_snapshot(env: &common::HostEnvironment) -> serde_json::Value {
    let network_type = env
        .network_type
        .clone()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "none".into());
    let v4 = env
        .interface_addresses
        .iter()
        .find(|addr| addr.is_ipv4())
        .map(|addr| addr.to_string());
    let v6 = env
        .interface_addresses
        .iter()
        .find(|addr| addr.is_ipv6())
        .map(|addr| addr.to_string());
    serde_json::json!({
        "v4": {"primaryAddress": v4, "primaryInterface": null, "primaryRouter": null},
        "v6": {"primaryAddress": v6, "primaryInterface": null},
        "wifi": {"ssid": env.wifi_ssid, "bssid": env.wifi_bssid},
        "cellular-data": {
            "carrier": null,
            "radio": if network_type == "cellular" { Some("cellular") } else { None },
        },
        "dns": [],
        "type": network_type,
        "interface": "",
        "expensive": env.network_is_expensive.unwrap_or(false),
    })
}

pub(crate) fn engine_network(engine: &Arc<crate::Engine>) -> serde_json::Value {
    network_snapshot(&engine.host_environment.lock().unwrap())
}

/// (title, subtitle, body, open_url)
pub type Notification = (String, String, String, String);
pub type ScriptNotifier = Arc<dyn Fn(Notification) + Send + Sync>;
pub type ScriptDial = Arc<dyn Fn(&str, u16) -> Result<StdTcpStream, CoreError> + Send + Sync>;

pub(crate) struct ScriptHost {
    pub(crate) store: Arc<Mutex<HashMap<String, String>>>,
    pub(crate) namespace: String,
    pub(crate) default_key: String,
    pub(crate) notifications: Arc<Mutex<Vec<Notification>>>,
    pub(crate) logs: Arc<Mutex<Vec<(String, String)>>>,
    pub(crate) http_policy: Option<ScriptHttpOptions>,
    pub(crate) http_requests: Mutex<i64>,
    pub(crate) dial: Option<ScriptDial>,
    pub(crate) skip_verify: bool,
    pub(crate) done: Mutex<Option<serde_json::Value>>,
    pub(crate) timers: Mutex<Vec<TimerState>>,
    pub(crate) next_timer: Mutex<u64>,
    pub(crate) http_tx: Mutex<Option<std::sync::mpsc::Sender<(u64, serde_json::Value)>>>,
    pub(crate) http_pending: AtomicU64,
    pub(crate) cookies: Arc<Mutex<HashMap<String, String>>>,
}

pub(crate) struct TimerState {
    pub(crate) id: u64,
    pub(crate) due: std::time::Instant,
    pub(crate) delay_ms: u64,
    pub(crate) interval: bool,
}

/// Register one native function as a global. The closure
/// captures its own `Arc<ScriptHost>` clone, so no thread-local
/// host lookup is needed; the function value lives in the
/// invocation's QuickJS context on the script thread.
pub(crate) fn register_native<'js, P, F>(
    ctx: &rquickjs::Ctx<'js>,
    name: &str,
    func: F,
) -> rquickjs::Result<()>
where
    F: rquickjs::function::IntoJsFunc<'js, P> + 'js,
{
    let function = rquickjs::Function::new(ctx.clone(), func)?.with_name(name)?;
    ctx.globals().set(name, function)
}

/// Render a QuickJS error with the thrown value recovered
/// (rquickjs `Error::Exception` alone carries no message).
pub(crate) fn js_error_text(ctx: &rquickjs::Ctx<'_>, error: rquickjs::Error) -> String {
    match rquickjs::CaughtError::from_error(ctx, error) {
        rquickjs::CaughtError::Exception(exception) => exception.to_string(),
        rquickjs::CaughtError::Value(value) => format!("{value:?}"),
        rquickjs::CaughtError::Error(error) => error.to_string(),
    }
}

/// Evaluate one script segment in the invocation context.
/// Each segment takes the context lock only for the eval itself,
/// so the event loop never holds it while waiting on timers or
/// $httpClient workers.
pub(crate) fn eval_js(context: &rquickjs::Context, source: &str) -> Result<(), String> {
    context.with(|ctx| {
        ctx.eval::<(), _>(source)
            .map_err(|error| js_error_text(&ctx, error))
    })
}

/// Drain pending QuickJS jobs (Promise/microtask queue) between
/// event-loop turns, as goja's event loop does. Stops once
/// $done has been called: the $done sentinel rejects the
/// current promise chain, and no further user code should run.
/// A job exception is returned, not swallowed.
pub(crate) fn drain_js_jobs(
    runtime: &rquickjs::Runtime,
    host: &Arc<ScriptHost>,
) -> Result<(), String> {
    loop {
        if host.done.lock().unwrap().is_some() {
            return Ok(());
        }
        match runtime.execute_pending_job() {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(job) => {
                let text = job.0.with(|ctx| {
                    let value = ctx.catch();
                    match value
                        .as_object()
                        .and_then(|object| rquickjs::Exception::from_object(object.clone()))
                    {
                        Some(exception) => exception.to_string(),
                        None => format!("{value:?}"),
                    }
                });
                return Err(text);
            }
        }
    }
}

/// Evaluate a segment, then drain microtasks. Microtasks run
/// even when the segment threw (a queued job may still call
/// $done, which takes precedence over the segment error, the
/// same precedence timers/$httpClient callbacks already had);
/// the segment error itself stays primary over a job error.
pub(crate) fn eval_and_drain(
    runtime: &rquickjs::Runtime,
    context: &rquickjs::Context,
    host: &Arc<ScriptHost>,
    source: &str,
) -> Result<(), String> {
    let outcome = eval_js(context, source);
    let drained = drain_js_jobs(runtime, host);
    match outcome {
        Err(error) => Err(error),
        Ok(()) => drained,
    }
}

pub(crate) const SCRIPT_PRELUDE: &str = r#"
function __sb_b64decode(s){var t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';var u=new Uint8Array(Math.floor(s.length*3/4));var o=0;var acc=0;var bits=0;for(var i=0;i<s.length;i++){var c=s.charAt(i);if(c==='=')break;var v=t.indexOf(c);if(v<0)continue;acc=(acc<<6)|v;bits+=6;if(bits>=8){bits-=8;u[o++]=(acc>>bits)&255;}}return u.subarray(0,o);}
function __sb_b64encode(u){var t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';var s='';for(var i=0;i<u.length;i+=3){var a=u[i];var b=i+1<u.length?u[i+1]:0;var c=i+2<u.length?u[i+2]:0;s+=t.charAt(a>>2)+t.charAt(((a&3)<<4)|(b>>4))+(i+1<u.length?t.charAt(((b&15)<<2)|(c>>6)):'=')+(i+2<u.length?t.charAt(c&63):'=');}return s;}
function __sb_headers_obj(list,full){
  if(full){return list.map(function(h){return {field:h[0],value:h[1]};});}
  var o={};for(var i=0;i<list.length;i++){if(!(list[i][0] in o))o[list[i][0]]=list[i][1];}return o;
}
function __sb_done_transform(v){
  if(v===undefined||v===null)return null;
  var o={};
  for(var k in v){
    if(k==="body"&&v[k] instanceof Uint8Array){o.body={__sb_b64:__sb_b64encode(v[k])};}
    else if(k==="inject"&&Array.isArray(v[k])){
      o.inject=v[k].map(function(item){
        var r={};for(var ik in item){r[ik]=(ik==="body"&&item[ik] instanceof Uint8Array)?{__sb_b64:__sb_b64encode(item[ik])}:item[ik];}return r;
      });
    }
    else if(k==="response"&&v[k]&&typeof v[k]==="object"){
      var r={};for(var rk in v[k]){r[rk]=(rk==="body"&&v[k][rk] instanceof Uint8Array)?{__sb_b64:__sb_b64encode(v[k][rk])}:v[k][rk];}o.response=r;
    } else o[k]=v[k];
  }
  return o;
}
globalThis.$done=function(v){__sb_done(JSON.stringify(__sb_done_transform(v)));throw {__sb_done_sentinel:true};};
globalThis.$persistentStore={
  read:function(key){var v=__sb_store_read(key===undefined?undefined:String(key));return v===undefined?null:v;},
  write:function(value,key){
    var data=(value===undefined||value===null)?undefined:(typeof value==="string"?value:(typeof value==="object"?JSON.stringify(value):String(value)));
    return __sb_store_write(data,key===undefined?undefined:String(key));
  }
};
globalThis.$notification={post:function(title,subtitle,body,extra){
  var link="";
  if(extra&&typeof extra==="object")link=extra.url||extra["open-url"]||"";
  else if(extra)link=String(extra);
  __sb_notify(JSON.stringify({title:title||"",subtitle:subtitle||"",body:body||"",url:link}));
}};
globalThis.$utils={ungzip:function(data){
  if(!(data instanceof Uint8Array))return null;
  var out=__sb_ungzip(__sb_b64encode(data));
  return out==null?null:__sb_b64decode(out);
}};
globalThis.console={};
["log","info","warn","error","debug"].forEach(function(level){
  console[level]=function(){
    var parts=[];
    for(var i=0;i<arguments.length;i++){var a=arguments[i];parts.push(typeof a==="object"?JSON.stringify(a):String(a));}
    __sb_log(level,parts.join(" "));
  };
});
globalThis.$httpClient={};
var __sb_http_callbacks={};
var __sb_http_next=1;
["get","post","put","patch","delete","head","options"].forEach(function(method){
  $httpClient[method]=function(options,callback){
    if(typeof callback!=="function")throw new TypeError("$httpClient requires a callback(error, response, data)");
    var req=(typeof options==="string")?{url:options}:Object.assign({},options);
    if(req.body instanceof Uint8Array)req.body={__sb_b64:__sb_b64encode(req.body)};
    var id=__sb_http_next++;
    __sb_http_callbacks[id]=callback;
    __sb_http(method.toUpperCase(),JSON.stringify(req),id);
  };
});
globalThis.__sb_http_callback=function(id,raw){
  var callback=__sb_http_callbacks[id];
  delete __sb_http_callbacks[id];
  if(!callback)return;
  var res=JSON.parse(raw);
  if(res.error){callback(res.error,null,undefined);}
  else{
    var data=res.body_b64!==undefined?__sb_b64decode(res.body_b64):res.body;
    callback(null,{status:res.status,headers:res.headers},data);
  }
};
var __sb_timer_callbacks={};
function __sb_set_timer(fn,delay,interval,args){
  if(typeof fn!=="function")throw new TypeError("timer callback must be a function");
  var ms=delay===undefined?0:Number(delay);
  if(!isFinite(ms)||ms<0)throw new TypeError("timer delay must be a finite non-negative number");
  var id=__sb_timer(ms,interval);
  __sb_timer_callbacks[id]=function(){fn.apply(null,args);};
  return id;
}
globalThis.setTimeout=function(fn,delay){return __sb_set_timer(fn,delay,false,Array.prototype.slice.call(arguments,2));};
globalThis.setInterval=function(fn,delay){return __sb_set_timer(fn,delay,true,Array.prototype.slice.call(arguments,2));};
globalThis.clearTimeout=function(id){delete __sb_timer_callbacks[id];__sb_clear_timer(id);};
globalThis.clearInterval=globalThis.clearTimeout;
globalThis.__sb_run_timer=function(id){var fn=__sb_timer_callbacks[id];if(fn)fn();};
"#;
