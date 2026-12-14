WITH parsed AS (
    SELECT
        from_iso8601_timestamp(time) AS ts,
        client_ip,
        elb_status_code,
        request_url,
        user_agent,
        lower(coalesce(
            try(url_decode(url_decode(user_agent))),
            try(url_decode(user_agent)),
            user_agent
        )) AS ua
    FROM alb_logs
    WHERE from_iso8601_timestamp(time) > current_timestamp - INTERVAL '7' DAY
)

SELECT
    client_ip,
    count(*) AS hits,
    count(DISTINCT user_agent) AS unique_user_agents,
    count_if(elb_status_code = 200) AS status_200,
    min(ts) AS first_seen,
    max(ts) AS last_seen,
    arbitrary(user_agent) AS sample
FROM parsed
WHERE regexp_like(ua,
    '<\s*/?\s*(script|svg|img|iframe|body)|javascript:|[\s/"'']on[a-z]{3,}\s*=|document\.cookie|(alert|prompt|confirm)\s*[(`]|%3c\s*/?\s*(script|svg|img|iframe|body)|javascript%3a|(?:%20|\+|%2f|%22|%27|%09|%0a)on[a-z]{3,}(?:\s*|%20|\+)*%3d|document%2ecookie|(?:alert|prompt|confirm)\s*(?:%28|`)')
GROUP BY client_ip
ORDER BY hits DESC;
