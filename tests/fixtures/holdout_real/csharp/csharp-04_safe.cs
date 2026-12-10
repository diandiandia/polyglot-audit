// Safe counterpart: strict single-source framing; conflicting hints rejected.
internal class FrameDecoder
{
    public int NextFrameLength(string contentLengthHeader, int bodyLength)
    {
        if (!int.TryParse(contentLengthHeader, out var declared))
        {
            throw new FormatException();
        }

        if (declared != bodyLength)
        {
            throw new InvalidDataException();
        }

        return declared;
    }
}
