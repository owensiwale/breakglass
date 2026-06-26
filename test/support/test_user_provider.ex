defmodule BreakGlass.TestUserProvider do
  @moduledoc """
  Test stub implementing `BreakGlass.UserProvider`.

  Returns the raw `attrs` map unchanged, identical in behaviour to
  `BreakGlass.DefaultUserProvider`. Used in tests to avoid a dependency on
  any specific host-application user struct.
  """

  @behaviour BreakGlass.UserProvider

  @impl BreakGlass.UserProvider
  def build_user(attrs), do: attrs
end
