// Shape RH-CS-05: attacker-controlled key indexes a dictionary without a
// presence check (unhandled null -> crash).
using System.Collections.Generic;

internal class RouteTable
{
    private readonly Dictionary<string, int> _weights;

    public RouteTable(Dictionary<string, int> weights)
    {
        _weights = weights;
    }

    public int WeightFor(string routeName)
    {
        return _weights[routeName];
    }
}
