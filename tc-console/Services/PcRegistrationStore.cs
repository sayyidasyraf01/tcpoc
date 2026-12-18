using Microsoft.Data.Sqlite;

namespace TcConsole.Services;

internal sealed class PcRegistrationStore : IDisposable
{
    internal enum NonceStatus { Accepted, AlreadyUsed, LimitReached }

    private readonly SqliteConnection connection;
    private readonly long medicalCenterId;

    internal PcRegistrationStore(PocOptions options)
    {
        medicalCenterId = options.MedicalCenterId;
        string path = options.DatabasePath ?? ":memory:";
        if (options.DatabasePath != null)
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);

        connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false,
            DefaultTimeout = 5
        }.ToString());
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS pc_registrations (
                    medical_center_id INTEGER NOT NULL,
                    machine_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_certificate_der BLOB NOT NULL,
                    PRIMARY KEY (medical_center_id, machine_id)
                );

                CREATE TABLE IF NOT EXISTS used_pc_nonces (
                    medical_center_id INTEGER NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at_unix_seconds INTEGER NOT NULL,
                    PRIMARY KEY (medical_center_id, nonce)
                );
                """;
            command.ExecuteNonQuery();
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    internal bool Save(string machineId, string keyId, byte[] publicCertificate, bool replace)
    {
        using var command = CreateCommand("""
            INSERT INTO pc_registrations (medical_center_id, machine_id, key_id, public_certificate_der)
            VALUES ($mc, $machine, $key, $certificate)
            ON CONFLICT (medical_center_id, machine_id) DO UPDATE
            SET key_id = excluded.key_id, public_certificate_der = excluded.public_certificate_der
            WHERE $replace = 1;
            """);
        BindIdentity(command, machineId, keyId);
        command.Parameters.AddWithValue("$certificate", publicCertificate);
        command.Parameters.AddWithValue("$replace", replace);
        return command.ExecuteNonQuery() == 1;
    }

    internal byte[]? FindCertificate(string machineId, string keyId)
    {
        using var command = CreateCommand("""
            SELECT public_certificate_der FROM pc_registrations
            WHERE medical_center_id = $mc AND machine_id = $machine AND key_id = $key;
            """);
        BindIdentity(command, machineId, keyId);
        return command.ExecuteScalar() as byte[];
    }

    internal NonceStatus RememberNonce(string nonce, long now)
    {
        using var transaction = connection.BeginTransaction();
        using var prune = CreateCommand("""
            DELETE FROM used_pc_nonces WHERE medical_center_id = $mc AND expires_at_unix_seconds <= $now;
            """, transaction);
        prune.Parameters.AddWithValue("$now", now);
        prune.ExecuteNonQuery();

        using var check = CreateCommand("""
            SELECT EXISTS (SELECT 1 FROM used_pc_nonces WHERE medical_center_id = $mc AND nonce = $nonce),
                   (SELECT COUNT(*) FROM used_pc_nonces WHERE medical_center_id = $mc);
            """, transaction);
        check.Parameters.AddWithValue("$nonce", nonce);
        using (var reader = check.ExecuteReader())
        {
            reader.Read();
            if (reader.GetBoolean(0))
                return NonceStatus.AlreadyUsed;
            if (reader.GetInt64(1) >= 4096)
                return NonceStatus.LimitReached;
        }

        using var insert = CreateCommand("""
            INSERT INTO used_pc_nonces (medical_center_id, nonce, expires_at_unix_seconds)
            VALUES ($mc, $nonce, $expires);
            """, transaction);
        insert.Parameters.AddWithValue("$nonce", nonce);
        // Proof timestamps can be accepted up to 30 seconds in the future and remain
        // eligible for 60 seconds, so retain a used nonce beyond that full window.
        insert.Parameters.AddWithValue("$expires", now + 120);
        insert.ExecuteNonQuery();
        transaction.Commit();
        return NonceStatus.Accepted;
    }

    private SqliteCommand CreateCommand(string sql, SqliteTransaction? transaction = null)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.Transaction = transaction;
        command.Parameters.AddWithValue("$mc", medicalCenterId);
        return command;
    }

    private static void BindIdentity(SqliteCommand command, string machineId, string keyId)
    {
        command.Parameters.AddWithValue("$machine", machineId);
        command.Parameters.AddWithValue("$key", keyId);
    }

    public void Dispose() => connection.Dispose();
}
