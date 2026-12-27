// Writes docs/openapi.json from the server's routes (src/api/*.rs), request types (Deserialize structs) and the
// operation notes and roles in docs/api.md. The test api::tests_openapi::openapi_matches_the_routes fails when the
// file and the code disagree; then run, from the repository root:  node scripts/gen-openapi.mjs
import fs from "node:fs";
const API = "crates/opspilot-server/src/api";
const VERSION = fs.readFileSync("Cargo.toml", "utf8").match(/^version = "([^"]+)"/m)[1];
function bal(src,i,open,close){let d=0;for(let j=i;j<src.length;j++){if(src[j]==open)d++;else if(src[j]==close){d--;if(d==0)return j;}}return -1;}
const ops=[];
for(const f of fs.readdirSync(API).filter(f=>f.endsWith(".rs")&&!f.startsWith("tests")&&f!="mod.rs")){
 const src=fs.readFileSync(API+"/"+f,"utf8");const pre=f=="agent.rs"?"/agent/v1":"/api/v1";
 let i=0;while((i=src.indexOf(".route(",i))>=0){const j=bal(src,i+6,"(",")");const body=src.slice(i+7,j);const path=pre+body.match(/"([^"]+)"/)[1];
  for(const m of body.matchAll(/(?:^|[\s.(,:])(get|post|put|patch|delete)\(\s*([a-z_:]+)\)/g)){
   const h=m[2].split("::").pop();const fi=src.indexOf("async fn "+h+"(");let info={file:f,path,method:m[1],handler:h};
   if(fi>=0){const sigEnd=src.indexOf("{",bal(src,src.indexOf("(",fi),"(",")"));const sig=src.slice(fi,sigEnd);const end=bal(src,sigEnd,"{","}");const b=src.slice(sigEnd,end);
    const roles=[...b.matchAll(/require\(Role::(\w+)\)/g)].map(x=>x[1]);
    info.role=roles[0]||(/\bAuth\b/.test(sig)?"Viewer(any)":(f=="agent.rs"?"agent":"public"));
    info.codes=[...new Set([...b.matchAll(/StatusCode::([A-Z_]+)/g)].map(x=>x[1]))];
    info.query=(sig.match(/Q(?:uery)?\(\w+\):\s*Q(?:uery)?<(\w+)>/)||[])[1];
    info.body=(sig.match(/Body\(\w+\):\s*Body<(\w+)>/)||sig.match(/Json\(\w+\):\s*Json<(\w+)>/)||[])[1];
    info.sigShort=sig.replace(/\s+/g," ").slice(0,200);}
   ops.push(info);}
  i=j;}}
// api.md rows → notes and roles by (method, path)
const md=fs.readFileSync("docs/api.md","utf8");let section="";const notes={};
for(const raw of md.split("\n")){const line=raw.replace(/\\\|/g,"¦");
 const h=line.match(/^### (.+)/);if(h){section=h[1].replace(/\s*\(.*\)\s*$/,"");continue;}
 const m=line.match(/^\| ([A-Z, ]+) \| ([^|]+) \| ([^|]*?) \| ?(.*?) ?\|$/);if(!m)continue;
 const methods=m[1].split(",").map(s=>s.trim().toLowerCase());const ps=[...m[2].matchAll(/`([^`]+)`/g)].map(x=>"/api/v1"+x[1].split("?")[0]);
 const roles=m[3].split("/").map(s=>s.trim());
 for(const path of ps)methods.forEach((mm,i)=>{notes[mm+" "+path]={section,role:roles[Math.min(i,roles.length-1)],note:m[4].replace(/¦/g,"|")};});
}
// request structs
const structs={};
for(const f of fs.readdirSync("crates/opspilot-server/src/api").filter(f=>f.endsWith(".rs")&&!f.startsWith("tests"))){
 const s=fs.readFileSync("crates/opspilot-server/src/api/"+f,"utf8");
 const re=/#\[derive\(([^)]*Deserialize[^)]*)\)\]\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([a-z]+\))? )?struct (\w+)\s*\{([\s\S]*?)\n\}/g;let m;
 while((m=re.exec(s))){const fields=[];let def=false;
  for(const line of m[4].split("\n")){const t=line.trim();if(t.startsWith("#[serde(default"))def=true;
   const fm=line.match(/^\s*(?:pub(?:\([a-z]+\))? )?(\w+):\s*(.+?),?\s*$/);if(fm&&!t.startsWith("//")&&!t.startsWith("#")){fields.push({name:fm[1],ty:fm[2],def});def=false;}}
  structs[m[3]]=fields;}}
function schemaOf(ty){
 let opt=false,nullable=false;
 let t=ty.replace(/std::collections::/g,"");
 if(t.startsWith("Option<Option<")){nullable=true;opt=true;t=t.slice(14,-2);}else if(t.startsWith("Option<")){opt=true;t=t.slice(7,-1);}
 const base=(x)=>{switch(x){case"String":return{type:"string"};case"i64":return{type:"integer",format:"int64"};case"u32":return{type:"integer",minimum:0};case"f64":return{type:"number"};case"bool":return{type:"boolean"};case"J":return{};case"Role":return{$ref:"#/components/schemas/Role"};case"Step":return{$ref:"#/components/schemas/Step"};}
  let m=x.match(/^Vec<(.+)>$/);if(m)return{type:"array",items:base(m[1])};
  m=x.match(/^(?:Map|BTreeMap)<String,\s*(.+)>$/);if(m)return{type:"object",additionalProperties:base(m[1])};
  throw new Error("type "+x);};
 let s=base(t);if(nullable)s={anyOf:[s,{type:"null"}]};return{s,opt};}
const schemas={Error:{type:"object",required:["error"],properties:{error:{type:"object",required:["code","message"],properties:{code:{type:"string"},message:{type:"string"}}}}},
 Role:{type:"string",enum:["viewer","operator","admin"]},
 Step:{type:"object",description:"A procedure step: `{name, server, action, params?, when?: success|failure|always, timeout_secs?, retries?, retry_delay_secs?}`, or (3.0) a wait step `{name, wait_for_check: <check name>, timeout_secs?}`. See docs/procedures.md.",additionalProperties:true}};
function structSchema(name){const fields=structs[name];if(!fields)throw new Error("no struct "+name);
 const props={},req=[];for(const f of fields){const {s,opt}=schemaOf(f.ty);props[f.name]=s;if(!opt&&!f.def)req.push(f.name);}
 const o={type:"object","x-rust-struct":name,properties:props};if(req.length)o.required=req;return o;}
const paths={};const tagsUsed=new Set();
const agentNotes={"/agent/v1/enroll":"Exchange a one-time enrollment token for an agent identity: `EnrollRequest` → `EnrollResponse` (opspilot-core protocol). Not signed.","/agent/v1/heartbeat":"Signed. `Heartbeat` (host, metrics, capabilities, services) → `HeartbeatResponse`.","/agent/v1/poll":"Signed. Long-poll (up to 25 s) for one signed job: `PollResponse`.","/agent/v1/result":"Signed. `JobResult` for a job this agent claimed.","/agent/v1/rotate":"Signed (3.0). `RotateRequest` with the new public key, after an administrator asked for a rotation."};
for(const o of ops){
 const key=o.method+" "+o.path;const n=notes[key];
 const agent=o.path.startsWith("/agent/");
 const tag=agent?"Agent protocol":(n?n.section:"Other");tagsUsed.add(tag);
 let role=agent?"agent":(n?n.role:o.role);
 if(!n&&!agent)console.error("no api.md row:",key);
 const fallback={"post /api/v1/auth/logout":"Ends this session.","delete /api/v1/tokens/{id}":"Revokes one of your API tokens.","get /api/v1/checks/{id}":"One check with its latest result.","patch /api/v1/checks/{id}":"Changes a check (the fields of the create request).","put /api/v1/resources/{id}":"Replaces a resource (the fields of the create request).","delete /api/v1/resources/{id}":"Deletes a resource and its dependency edges.","get /api/v1/automations":"Automations with their trigger, limits and last runs.","get /api/v1/automations/{id}":"One automation.","delete /api/v1/automations/{id}":"Deletes an automation."};
 const op={tags:[tag],summary:(agent?agentNotes[o.path]:(n&&n.note?n.note:fallback[key]||"")).replace(/\s+/g," ").slice(0,2000),"x-opspilot-role":role};
 if(o.path.includes("{id}"))op.parameters=[{name:"id",in:"path",required:true,schema:{type:"integer",format:"int64"}}];
 if(o.query){op.parameters=(op.parameters||[]).concat(structs[o.query].map(f=>{const {s}=schemaOf(f.ty);return{name:f.name,in:"query",required:!f.ty.startsWith("Option<"),schema:s};}));}
 if(o.body){schemas[o.body]=structSchema(o.body);op.requestBody={required:true,content:{"application/json":{schema:{$ref:"#/components/schemas/"+o.body}}}};}
 const codes=(o.codes||[]).filter(c=>["OK","CREATED","ACCEPTED","NO_CONTENT"].includes(c));
 const num={OK:"200",CREATED:"201",ACCEPTED:"202",NO_CONTENT:"204"};
 const ok=codes.length?codes.map(c=>num[c]):["200"];
 op.responses={};for(const c of ok)op.responses[c]=c=="204"?{description:"Done"}:{description:"Success",content:{"application/json":{schema:{}}}};
 op.responses.default={description:"An error",content:{"application/json":{schema:{$ref:"#/components/schemas/Error"}}}};
 if(agent)op.security=[{agentSignature:[]}];
 if(o.path=="/api/v1/setup"||o.path=="/api/v1/auth/login"||agent&&o.path.endsWith("/enroll"))op.security=[];
 (paths[o.path]=paths[o.path]||{})[o.method]=op;}
const doc={openapi:"3.1.0",info:{title:"OpsPilot API",version:VERSION,description:"The dashboard's and the CLI's JSON API (`/api/v1`) and the agents' signed protocol (`/agent/v1`). Conventions (errors, paging, confirmation, rate limits): docs/api.md. `x-opspilot-role` is the least role an operation needs; `policy` means the action classes' required roles decide (docs/security.md). This file is checked against the server's routes and request types by a test (`openapi_matches_the_routes`)."},
 servers:[{url:"/"}],
 security:[{session:[],csrf:[]},{token:[]}],
 tags:[...tagsUsed].map(t=>({name:t})),paths,
 components:{securitySchemes:{session:{type:"apiKey",in:"cookie",name:"opspilot_session",description:"From POST /api/v1/auth/login. Every non-GET request also needs the csrf header."},csrf:{type:"apiKey",in:"header",name:"X-CSRF-Token",description:"`csrf_token` from /auth/me or the sign-in response."},token:{type:"http",scheme:"bearer",description:"An API token (`opk_…`); no CSRF header."},agentSignature:{type:"apiKey",in:"header",name:"x-opspilot-signature",description:"Ed25519 over method, path, x-opspilot-time, x-opspilot-nonce and the body's SHA-256, with x-opspilot-agent; see docs/agent-architecture.md."}},schemas}};
fs.writeFileSync("docs/openapi.json",JSON.stringify(doc,null,2)+"\n");
console.log("paths",Object.keys(paths).length,"ops",ops.length,"schemas",Object.keys(schemas).length);
