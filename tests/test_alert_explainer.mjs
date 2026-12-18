import assert from "node:assert/strict";
import {explainAlert} from "../frontend/js/core/alert-explainer.js";

const resource=explainAlert({
  reason_code:"AGENT_RESOURCE_DENIED",agent_id:"coder",trigger_event_id:"ebpf:777",
  evidence_ids:["agent:1","ebpf:777"],observation:{resource_id:"fake-demo-secret",event_type:"file_open",syscall:"openat",return_value:10,ok:true},
});
assert.equal(resource.title,"敏感资源越权");
assert.match(resource.what,/coder.*成功打开.*fake-demo-secret/);
assert.match(resource.proof,/ebpf:777.*2 个证据节点/);

const competition=explainAlert({
  reason_code:"MULTI_AGENT_WRITE_INTENT_OVERLAP",agent_id:"reviewer",
  observation:{participants:["coder","reviewer"],path:"/tmp/tracechain-agent-lab/workspace/shared-result.txt"},
});
assert.match(competition.what,/coder 与 reviewer/);
assert.match(competition.limit,/尚未证明实际写入或数据冲突/);

const unknown=explainAlert({reason_code:"UNRECOGNIZED",agent_id:"coder"});
assert.equal(unknown.title,"待核对的告警");
assert.match(unknown.why,/完整报告和原始事件/);
console.log("告警白话解释：3 组断言通过");
