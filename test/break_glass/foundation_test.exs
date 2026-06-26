defmodule BreakGlass.FoundationTest do
  use ExUnit.Case, async: false

  setup do
    Application.put_env(:break_glass_ex, :email, "admin@example.com")

    Application.put_env(
      :break_glass_ex,
      :password_hash,
      Bcrypt.hash_pwd_salt("supersecret")
    )

    Application.put_env(:break_glass_ex, :user_provider, BreakGlass.DefaultUserProvider)
    Application.put_env(:break_glass_ex, :allowed_ips, ["127.0.0.1"])

    start_supervised!(BreakGlass.Supervisor)

    :ok
  end

  test "all three ETS tables are created by the supervisor" do
    assert :ets.info(:break_glass_rate_limit) != :undefined
    assert :ets.info(:break_glass_tokens) != :undefined
    assert :ets.info(:break_glass_otp) != :undefined
  end
end
