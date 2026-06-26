import Config

# Break-glass configuration is provided by the host application at runtime.
# Add the following to your config/runtime.exs:
#
#   config :break_glass_ex,
#     email:         System.fetch_env!("BREAK_GLASS_EMAIL"),
#     password_hash: System.fetch_env!("BREAK_GLASS_PASSWORD_HASH"),
#     user_provider: MyApp.BreakGlassUserProvider

if config_env() == :test, do: import_config("test.exs")
