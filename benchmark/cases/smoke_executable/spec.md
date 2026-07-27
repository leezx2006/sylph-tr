# Smoke Executable

这是用于验证 Sylph-TR benchmark 端到端链路的最小协议案例。

系统生成一个不发送到网络的新鲜秘密和一个公开新鲜值，分别记录 `Generated` 与 `Published` 事件，并只把公开值发送到网络。

模型必须能够执行到两个事件；秘密不应被攻击者获知，公开值则应能被攻击者获知。
