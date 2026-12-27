using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;

namespace Vulnex.Api.Tests;

/// <summary>
/// Wraps a real connection and counts what the code under test asks the database for: statements sent and
/// rows read back. Everything is passed straight through, so the answers are the database's own.
/// </summary>
public sealed class CountingConnection : DbConnection
{
    readonly DbConnection _inner;
    public int Statements { get; private set; }
    public long RowsRead { get; private set; }

    public CountingConnection(DbConnection inner) => _inner = inner;

    internal void Statement() => Statements++;
    internal void Row() => RowsRead++;

    [AllowNull]
    public override string ConnectionString { get => _inner.ConnectionString; set => _inner.ConnectionString = value; }
    public override string Database => _inner.Database;
    public override string DataSource => _inner.DataSource;
    public override string ServerVersion => _inner.ServerVersion;
    public override ConnectionState State => _inner.State;
    public override void ChangeDatabase(string databaseName) => _inner.ChangeDatabase(databaseName);
    public override void Close() => _inner.Close();
    public override void Open() => _inner.Open();
    protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => _inner.BeginTransaction(isolationLevel);
    protected override DbCommand CreateDbCommand() => new CountingCommand(this, _inner.CreateCommand());
    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}

sealed class CountingCommand : DbCommand
{
    readonly CountingConnection _conn;
    readonly DbCommand _inner;

    public CountingCommand(CountingConnection conn, DbCommand inner)
    {
        _conn = conn;
        _inner = inner;
    }

    [AllowNull]
    public override string CommandText { get => _inner.CommandText; set => _inner.CommandText = value; }
    public override int CommandTimeout { get => _inner.CommandTimeout; set => _inner.CommandTimeout = value; }
    public override CommandType CommandType { get => _inner.CommandType; set => _inner.CommandType = value; }
    public override bool DesignTimeVisible { get => _inner.DesignTimeVisible; set => _inner.DesignTimeVisible = value; }
    public override UpdateRowSource UpdatedRowSource { get => _inner.UpdatedRowSource; set => _inner.UpdatedRowSource = value; }
    protected override DbConnection? DbConnection { get => _conn; set { } }
    protected override DbParameterCollection DbParameterCollection => _inner.Parameters;
    protected override DbTransaction? DbTransaction { get => _inner.Transaction; set => _inner.Transaction = value; }
    public override void Cancel() => _inner.Cancel();
    public override void Prepare() => _inner.Prepare();
    protected override DbParameter CreateDbParameter() => _inner.CreateParameter();

    public override int ExecuteNonQuery()
    {
        _conn.Statement();
        return _inner.ExecuteNonQuery();
    }

    public override object? ExecuteScalar()
    {
        _conn.Statement();
        return _inner.ExecuteScalar();
    }

    protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
    {
        _conn.Statement();
        return new CountingReader(_conn, _inner.ExecuteReader(behavior));
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}

sealed class CountingReader : DbDataReader
{
    readonly CountingConnection _conn;
    readonly DbDataReader _r;

    public CountingReader(CountingConnection conn, DbDataReader reader)
    {
        _conn = conn;
        _r = reader;
    }

    public override bool Read()
    {
        var more = _r.Read();
        if (more) _conn.Row();
        return more;
    }

    public override int Depth => _r.Depth;
    public override int FieldCount => _r.FieldCount;
    public override bool HasRows => _r.HasRows;
    public override bool IsClosed => _r.IsClosed;
    public override int RecordsAffected => _r.RecordsAffected;
    public override object this[int ordinal] => _r[ordinal];
    public override object this[string name] => _r[name];
    public override bool GetBoolean(int ordinal) => _r.GetBoolean(ordinal);
    public override byte GetByte(int ordinal) => _r.GetByte(ordinal);
    public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => _r.GetBytes(ordinal, dataOffset, buffer, bufferOffset, length);
    public override char GetChar(int ordinal) => _r.GetChar(ordinal);
    public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => _r.GetChars(ordinal, dataOffset, buffer, bufferOffset, length);
    public override string GetDataTypeName(int ordinal) => _r.GetDataTypeName(ordinal);
    public override DateTime GetDateTime(int ordinal) => _r.GetDateTime(ordinal);
    public override decimal GetDecimal(int ordinal) => _r.GetDecimal(ordinal);
    public override double GetDouble(int ordinal) => _r.GetDouble(ordinal);
    public override IEnumerator GetEnumerator() => ((IEnumerable)_r).GetEnumerator();
    [return: DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.PublicProperties)]
    public override Type GetFieldType(int ordinal) => _r.GetFieldType(ordinal);
    public override float GetFloat(int ordinal) => _r.GetFloat(ordinal);
    public override Guid GetGuid(int ordinal) => _r.GetGuid(ordinal);
    public override short GetInt16(int ordinal) => _r.GetInt16(ordinal);
    public override int GetInt32(int ordinal) => _r.GetInt32(ordinal);
    public override long GetInt64(int ordinal) => _r.GetInt64(ordinal);
    public override string GetName(int ordinal) => _r.GetName(ordinal);
    public override int GetOrdinal(string name) => _r.GetOrdinal(name);
    public override string GetString(int ordinal) => _r.GetString(ordinal);
    public override object GetValue(int ordinal) => _r.GetValue(ordinal);
    public override int GetValues(object[] values) => _r.GetValues(values);
    public override bool IsDBNull(int ordinal) => _r.IsDBNull(ordinal);
    public override bool NextResult() => _r.NextResult();
    public override void Close() => _r.Close();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _r.Dispose();
        base.Dispose(disposing);
    }
}
