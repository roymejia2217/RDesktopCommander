using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace DesktopCommander.UiBridge;

internal sealed class NamedPipeBridgeServer
{
    public const string PipeName = "DesktopCommander.UiBridge.v1";
    private const int MaxRequestBytes = 64 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

    private readonly string _pipeName;
    private readonly Func<Task>? _beforeReply;
    public NamedPipeBridgeServer() : this(PipeName, null) { }

    internal NamedPipeBridgeServer(string pipeName, Func<Task>? beforeReply)
    {
        _pipeName = pipeName;
        _beforeReply = beforeReply;
    }

    private readonly UiSnapshotService _snapshotService = new();
    private readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
    };

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            await using var pipe = new NamedPipeServerStream(
                _pipeName,
                PipeDirection.InOut,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

            await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await HandleConnectionAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException) when (!cancellationToken.IsCancellationRequested)
            {
                // The peer can close after submitting its request but before
                // WriteLineAsync or StreamWriter.DisposeAsync flushes the reply.
                // Retire only this connection; keep the listener alive.
            }
        }
    }

    private async Task HandleConnectionAsync(
        NamedPipeServerStream pipe,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(RequestTimeout);

        using var reader = new StreamReader(
            pipe,
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true),
            detectEncodingFromByteOrderMarks: false,
            bufferSize: 4096,
            leaveOpen: true);
        await using var writer = new StreamWriter(
            pipe,
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            bufferSize: 4096,
            leaveOpen: true)
        {
            AutoFlush = true,
            NewLine = "\n",
        };

        BridgeEnvelope response;
        try
        {
            var line = await reader.ReadLineAsync(timeout.Token).ConfigureAwait(false);
            if (line is null)
            {
                return;
            }

            if (Encoding.UTF8.GetByteCount(line) > MaxRequestBytes)
            {
                response = BridgeEnvelope.Failure("REQUEST_TOO_LARGE", "The UI bridge request exceeds the allowed size.");
            }
            else
            {
                response = Dispatch(line);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            response = BridgeEnvelope.Failure("REQUEST_TIMEOUT", "The UI bridge request timed out.");
        }
        catch (JsonException)
        {
            response = BridgeEnvelope.Failure("INVALID_JSON", "The UI bridge request is not valid JSON.");
        }
        catch (BridgeException ex)
        {
            response = BridgeEnvelope.Failure(ex.Code, ex.Message);
        }
        catch
        {
            response = BridgeEnvelope.Failure("INTERNAL_ERROR", "The UI bridge request failed.");
        }

        var json = JsonSerializer.Serialize(response, _json);
        if (_beforeReply is not null) await _beforeReply().ConfigureAwait(false);
        await writer.WriteLineAsync(json.AsMemory(), cancellationToken).ConfigureAwait(false);
    }

    private BridgeEnvelope Dispatch(string json)
    {
        var request = JsonSerializer.Deserialize<BridgeRequest>(json, _json)
            ?? throw new BridgeException("INVALID_REQUEST", "The UI bridge request body is empty.");

        return request.Method switch
        {
            "health" => BridgeEnvelope.Success(_snapshotService.GetHealth()),
            "snapshot" => BridgeEnvelope.Success(_snapshotService.Capture(request)),
            _ => BridgeEnvelope.Failure("UNKNOWN_METHOD", "The requested UI bridge method is not supported."),
        };
    }
}
