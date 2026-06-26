defmodule BreakGlass.MockMailer do
  @moduledoc false

  def deliver(_email), do: {:ok, %{id: "test"}}
end
