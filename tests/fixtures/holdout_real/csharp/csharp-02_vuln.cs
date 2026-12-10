// Shape RH-CS-02: raw exception text (with client input) returned to callers.
using System;

internal class GatewayHandler
{
    public string Handle(string rawHeader)
    {
        try
        {
            return "ok:" + int.Parse(rawHeader);
        }
        catch (Exception ex)
        {
            // Reflects the offending input back to the client.
            return "error " + ex.Message;
        }
    }
}
