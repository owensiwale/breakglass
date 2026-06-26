defmodule BreakGlass.LoggingTest do
  use ExUnit.Case, async: false
  import ExUnit.CaptureLog

  @test_email "bg@test.com"
  @test_password "test_password"
  @test_ip "127.0.0.1"

  setup do
    Application.put_env(:break_glass_ex, :email, @test_email)
    Application.put_env(:break_glass_ex, :password_hash, Bcrypt.hash_pwd_salt(@test_password))
    Application.put_env(:break_glass_ex, :user_provider, BreakGlass.DefaultUserProvider)
    Application.put_env(:break_glass_ex, :mailer, BreakGlass.MockMailer)
    Application.put_env(:break_glass_ex, :allowed_ips, [@test_ip, "10.0.0.1", "192.168.1.1"])

    start_supervised!(BreakGlass.Supervisor)

    :ok
  end

  test "successful login logs warning containing 'BreakGlass' and the IP" do
    # Authenticate first to store an OTP
    assert {:ok, :otp_required} = BreakGlass.authenticate(@test_email, @test_password, @test_ip)
    [{:pending_otp, code, _}] = :ets.lookup(:break_glass_otp, :pending_otp)

    log =
      capture_log(fn ->
        BreakGlass.verify_otp(code, @test_ip)
      end)

    assert log =~ "BreakGlass"
    assert log =~ @test_ip
  end

  test "failed OTP logs warning containing the IP and reason" do
    # Generate a real OTP so there is something pending to fail against
    assert {:ok, :otp_required} = BreakGlass.authenticate(@test_email, @test_password, @test_ip)

    log =
      capture_log(fn ->
        BreakGlass.verify_otp("wrong_code", "10.0.0.1")
      end)

    assert log =~ "10.0.0.1"
    # The log message should contain the failure reason (invalid or no_pending_otp)
    assert log =~ ~r/invalid|no_pending_otp/
  end

  test "lockout logs warning containing the IP and attempt count" do
    ip = "192.168.1.1"

    # Make 4 failing calls without capturing (to warm up the counter)
    for _ <- 1..4 do
      BreakGlass.RateLimiter.record_failed_attempt(ip)
    end

    # 5th attempt triggers the lockout warning
    log =
      capture_log(fn ->
        BreakGlass.RateLimiter.record_failed_attempt(ip)
      end)

    assert log =~ ip
    assert log =~ ~r/\d+/
  end
end
