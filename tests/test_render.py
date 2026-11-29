

def test_user_agent_follows_the_running_browser():
    from suveren.render import USER_AGENT, user_agent

    assert "Chrome/134.0.0.0 " in user_agent("134.0.6998.35")
    assert user_agent("") == USER_AGENT and user_agent("unknown") == USER_AGENT
