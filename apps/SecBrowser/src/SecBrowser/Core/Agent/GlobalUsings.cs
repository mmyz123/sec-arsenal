// 服务拆分过渡期：让服务类可以直接使用 AgentActions 的嵌套类型与静态常量
// （Economy / DevToolsDockState / AgentScripts 等），避免在每个文件重复限定名。
global using static SecBrowser.Core.Agent.AgentActions;
