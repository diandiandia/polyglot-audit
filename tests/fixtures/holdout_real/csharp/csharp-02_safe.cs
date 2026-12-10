// Safe counterpart: generic error surface, details only to server logs.
using System;

internal class GatewayHandler
{
    public string Handle(string rawHeader)
    {
        try
        {
            return "ok:" + int.Parse(rawHeader);
        }
        catch (Exception)
        {
            return "bad_request";
        }
    }
}
