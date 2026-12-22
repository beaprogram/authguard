import jakarta.persistence.EntityManager;
import java.sql.Connection;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;

class SearchRepository {

    private static final String BASE = "select * from item where owner_id = :ownerId";

    EntityManager em;
    JdbcTemplate jdbc;
    Connection connection;

    List<?> concatenated(Long ownerId, String text) {
        // ruleid: authguard.sql-built-by-concatenation
        return em.createNativeQuery(BASE + " and name like '%" + text + "%'")
                .setParameter("ownerId", ownerId)
                .getResultList();
    }

    List<?> viaLocalVariable(String text) {
        String sql = BASE + " and name like '%" + escape(text) + "%'";
        // ruleid: authguard.sql-built-by-concatenation
        return em.createNativeQuery(sql).getResultList();
    }

    List<?> jdbcFormatted(String column) {
        // ruleid: authguard.sql-built-by-concatenation
        return jdbc.queryForList(String.format("select %s from item", column));
    }

    void plainJdbc(String name) throws Exception {
        // ruleid: authguard.sql-built-by-concatenation
        connection.prepareStatement("delete from item where name = '" + name + "'");
    }

    List<?> bound(Long ownerId, String text) {
        // ok: authguard.sql-built-by-concatenation
        return em.createNativeQuery(BASE + " and name like :pattern")
                .setParameter("ownerId", ownerId)
                .setParameter("pattern", "%" + escape(text) + "%")
                .getResultList();
    }

    List<?> jdbcBound(String name) {
        // ok: authguard.sql-built-by-concatenation
        return jdbc.queryForList("select * from item where name = ?", name);
    }

    static String escape(String text) {
        return text.replace("%", "\\%");
    }
}
