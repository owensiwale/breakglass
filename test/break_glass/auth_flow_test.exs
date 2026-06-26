defmodule BreakGlass.AuthFlowTest do
  use ExUnit.Case, async: false

  @test_email "bg@test.com"
  @test_password "test_password"
  @test_ip "127.0.0.1"

  setup do
    Application.put_env(:break_glass_ex, :email, @test_email)
    Application.put_env(:break_glass_ex, :password_hash, Bcrypt.hash_pwd_salt(@test_password))
    Application.put_env(:break_glass_ex, :user_provider, BreakGlass.DefaultUserProvider)
    Application.put_env(:break_glass_ex, :mailer, BreakGlass.MockMailer)
    Application.put_env(:break_glass_ex, :allowed_ips, [@test_ip])

    start_supervised!(BreakGlass.Supervisor)

    :ok
  end

  test "happy path: authenticate then verify OTP returns break-glass user" do
    # Step 1: authenticate with correct credentials
    assert {:ok, :otp_required} = BreakGlass.authenticate(@test_email, @test_password, @test_ip)

    # Read the OTP that was stored in ETS
    [{:pending_otp, code, _issued_at}] = :ets.lookup(:break_glass_otp, :pending_otp)
    assert is_binary(code)
    assert String.length(code) == 6

    # Step 2: verify the OTP
    assert {:ok, user} = BreakGlass.verify_otp(code, @test_ip)

    # The DefaultUserProvider returns the attrs map with break_glass: true
    assert user.break_glass == true
  end
end
