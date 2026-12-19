package com.openfreevpn.app.data.local

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "vpn_servers")
data class VpnServerEntity(
    @PrimaryKey val id: String,
    val name: String,
    val protocol: String,
    val host: String,
    val port: Int,
    val countryCode: String,
    val countryName: String,
    val latencyMs: Int?,
    val speedMbps: Double?,
    val score: Int,
    val source: String,
    val singboxOutboundJson: String?,
    val rawConfig: String,
    val updatedAt: String,
    val isFavorite: Boolean = false,
    val isCustom: Boolean = false,
) {
    fun toDomain(): VpnServer = VpnServer(
        id = id,
        name = name,
        protocol = VpnProtocol.fromWire(protocol),
        host = host,
        port = port,
        countryCode = countryCode,
        countryName = countryName,
        latencyMs = latencyMs,
        speedMbps = speedMbps,
        score = score,
        source = source,
        singboxOutboundJson = singboxOutboundJson,
        rawConfig = rawConfig,
        updatedAt = updatedAt,
        isFavorite = isFavorite,
        isCustom = isCustom,
    )

    companion object {
        fun fromDomain(server: VpnServer): VpnServerEntity = VpnServerEntity(
            id = server.id,
            name = server.name,
            protocol = server.protocol.wireName,
            host = server.host,
            port = server.port,
            countryCode = server.countryCode,
            countryName = server.countryName,
            latencyMs = server.latencyMs,
            speedMbps = server.speedMbps,
            score = server.score,
            source = server.source,
            singboxOutboundJson = server.singboxOutboundJson,
            rawConfig = server.rawConfig,
            updatedAt = server.updatedAt,
            isFavorite = server.isFavorite,
            isCustom = server.isCustom,
        )
    }
}

@Dao
interface ServerDao {
    @Query(
        "SELECT * FROM vpn_servers " +
            "ORDER BY isFavorite DESC, CASE WHEN latencyMs IS NULL THEN 1 ELSE 0 END ASC, latencyMs ASC, score DESC"
    )
    fun observeAll(): Flow<List<VpnServerEntity>>

    @Query("SELECT * FROM vpn_servers WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): VpnServerEntity?

    @Query("SELECT id FROM vpn_servers WHERE isFavorite = 1")
    suspend fun getFavoriteIds(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(servers: List<VpnServerEntity>)

    @Query("DELETE FROM vpn_servers WHERE isCustom = 0 AND isFavorite = 0")
    suspend fun clearNonPinnedRemote()

    @Query("UPDATE vpn_servers SET isFavorite = :favorite WHERE id = :id")
    suspend fun setFavorite(id: String, favorite: Boolean)

    @Query("UPDATE vpn_servers SET latencyMs = :latencyMs WHERE id = :id")
    suspend fun updateLatency(id: String, latencyMs: Int?)

    @Query("DELETE FROM vpn_servers WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM vpn_servers WHERE id IN (:ids)")
    suspend fun deleteByIds(ids: List<String>)
}

@Database(entities = [VpnServerEntity::class], version = 1, exportSchema = false)
abstract class ServerDatabase : RoomDatabase() {
    abstract fun serverDao(): ServerDao

    companion object {
        @Volatile
        private var instance: ServerDatabase? = null

        fun getInstance(context: Context): ServerDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    ServerDatabase::class.java,
                    "openfree_vpn.db",
                ).fallbackToDestructiveMigration()
                    .build()
                    .also { instance = it }
            }
        }
    }
}
