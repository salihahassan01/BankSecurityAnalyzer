using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace BankApi.Tests.Infrastructure;

public sealed record CapturedLog(string Category, LogLevel Level, string Message);

public sealed class InMemoryLogSink
{
    private readonly ConcurrentQueue<CapturedLog> _entries = new();

    public IReadOnlyCollection<CapturedLog> Entries => _entries.ToArray();

    public void Add(CapturedLog entry) => _entries.Enqueue(entry);

    public bool Contains(string text) => _entries.Any(e => e.Message.Contains(text, StringComparison.Ordinal));
}

public sealed class InMemoryLoggerProvider(InMemoryLogSink sink) : ILoggerProvider
{
    public ILogger CreateLogger(string categoryName) => new SinkLogger(categoryName, sink);

    public void Dispose()
    {
    }

    private sealed class SinkLogger(string category, InMemoryLogSink sink) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            sink.Add(new CapturedLog(category, logLevel, formatter(state, exception)));
    }
}
