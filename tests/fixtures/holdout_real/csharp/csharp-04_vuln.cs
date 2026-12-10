// Shape RH-CS-04: unvalidated header value flips the framing state machine
// (message boundary desync).
internal class FrameDecoder
{
    public int NextFrameLength(string contentLengthHeader, int bodyLength)
    {
        if (contentLengthHeader.StartsWith("chunked", StringComparison.OrdinalIgnoreCase))
        {
            return bodyLength; // header text and framing disagree
        }
        return contentLengthHeader.Length;
    }
}
