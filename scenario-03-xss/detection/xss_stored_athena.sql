WITH stored AS (
    SELECT
        from_iso8601_timestamp(time) AS ts,
        client_ip,
        request_verb,
        elb_status_code,
        request_url,
        user_agent
    FROM alb_logs
    WHERE from_iso8601_timestamp(time) > current_timestamp - INTERVAL '7' DAY
      AND regexp_like(lower(request_url), '/vulnerabilities/xss_s(/|$|\?)')
)

SELECT
    client_ip,
    count_if(request_verb = 'POST') AS submissions,
    count_if(request_verb = 'GET' AND elb_status_code = 200) AS served_200,
    count(*) AS hits,
    min(ts) AS first_seen,
    max(ts) AS last_seen,
    arbitrary(request_url) AS sample
FROM stored
GROUP BY client_ip
HAVING count_if(request_verb = 'POST') > 0
ORDER BY submissions DESC;
