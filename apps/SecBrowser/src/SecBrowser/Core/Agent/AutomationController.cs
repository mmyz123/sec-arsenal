using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

public enum AgentState
{
    Idle,
    Working,
    Paused,
    Terminated,
}

/// <summary>
/// Controls agent execution state. The agent can operate at any time; the only
/// pauses come from explicit control (agent.pause) or the login-page safety
/// guard. Human-activity detection has been removed.
/// </summary>
public sealed class AutomationController
{
    private readonly object _gate = new();
    private AgentState _state = AgentState.Idle;
    private bool _everTerminated;

    public event Action<AgentState>? StateChanged;

    public AgentState State
    {
        get
        {
            lock (_gate)
            {
                return _state;
            }
        }
    }

    public bool IsTerminated
    {
        get
        {
            lock (_gate)
            {
                return _everTerminated;
            }
        }
    }

    public void SetWorking()
    {
        lock (_gate)
        {
            if (_everTerminated)
            {
                return;
            }

            SetState(AgentState.Working);
        }
    }

    public void SetIdle()
    {
        lock (_gate)
        {
            SetState(AgentState.Idle);
        }
    }

    public void Pause() => SetState(AgentState.Paused);

    public void Resume()
    {
        lock (_gate)
        {
            // Terminate is not permanent: resume clears it so the agent can be
            // restored without restarting the app.
            _everTerminated = false;
            SetState(AgentState.Working);
        }
    }

    public void Terminate()
    {
        lock (_gate)
        {
            _everTerminated = true;
            SetState(AgentState.Terminated);
        }
    }

    /// <summary>
    /// Returns immediately if the agent is allowed to operate. If the agent is
    /// paused or terminated, fails fast with a clear message (no 15s wait) so a
    /// blocked operation is visible right away instead of appearing "stuck".
    /// </summary>
    public bool WaitForPermission(CancellationToken ct, int timeoutMs = 15000)
    {
        lock (_gate)
        {
            if (_everTerminated)
            {
                throw RpcException.State("Agent 已被终止，请重启应用后恢复", "agent 已终止，重启应用后恢复");
            }

            if (_state == AgentState.Paused)
            {
                throw RpcException.State("Agent 当前处于暂停状态，请先调用 agent.resume", "调用 agent.resume 恢复执行");
            }

            return true;
        }
    }

    private void SetState(AgentState newState)
    {
        if (_state == newState)
        {
            return;
        }

        _state = newState;
        StateChanged?.Invoke(_state);
    }
}