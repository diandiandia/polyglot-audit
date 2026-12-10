// Safe counterpart: TryGetValue with explicit fallback.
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
        return _weights.TryGetValue(routeName, out var weight) ? weight : 0;
    }
}
