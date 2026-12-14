WITH decoded AS (
    SELECT
        from_iso8601_timestamp(time) AS ts,
        client_ip,
        elb_status_code,
        request_url,
        lower(coalesce(
            try(url_decode(url_decode(request_url))),
            try(url_decode(request_url)),
            request_url
        )) AS url
    FROM alb_logs
    WHERE from_iso8601_timestamp(time) > current_timestamp - INTERVAL '7' DAY
)

SELECT
    client_ip,
    count(*) AS hits,
    count(DISTINCT request_url) AS unique_payloads,
    count_if(elb_status_code = 200) AS status_200,
    min(ts) AS first_seen,
    max(ts) AS last_seen,
    arbitrary(request_url) AS sample
FROM decoded
WHERE regexp_like(url,
    'document\.(write|writeln|location|url)\b|innerhtml\b|outerhtml\b|insertadjacenthtml\b|\beval\b|\bsettimeout\b|\bsetinterval\b|\bsrcdoc\b|\bpostmessage\b|location\.(hash|search|href)\b|data:text/html|vbscript:')
GROUP BY client_ip
ORDER BY unique_payloads DESC;
