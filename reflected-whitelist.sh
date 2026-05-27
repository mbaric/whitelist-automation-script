#!/usr/bin/env bash
# reflected-whitelist.sh
set -euo pipefail

USERNAME="matija"
SERVICES="${SERVICES:-${SERVICE:-4 5}}"    # 1=HTTP, 2=FTP, 3=SSH, 4=SSH/FTP, 5=tickets.roverd.app, 6=bi.roverd.com
EXPIRES="${EXPIRES:-24}"   # 1=1h, 6=6h, 24=1day, 168=1week, 720=1month
COMMENT="${1:-auto}"

curl_silent() {
  curl -sk --connect-timeout 10 --max-time 30 "$@"
}

extract_csrf() {
  perl -ne 'if (/name=["'\'']csrfmiddlewaretoken["'\''][^>]*value=["'\'']([^"'\'']+)/) { print $1; exit }'
}

extract_user_id() {
  perl -ne 'if (/name=["'\'']user["'\''][^>]*value=["'\'']([^"'\'']+)/) { print $1; exit }'
}

service_name() {
  local host_name="$1"
  local service="$2"

  case "$service" in
    1) echo "HTTP" ;;
    2) echo "FTP" ;;
    3) echo "SSH" ;;
    4) echo "SSH/FTP" ;;
    5)
      case "$host_name" in
        ded4703) echo "tickets.roverd.app" ;;
        ded471) echo "Litespeed" ;;
        *) echo "service-5" ;;
      esac
      ;;
    6) echo "bi.roverd.com" ;;
    *) echo "service-$service" ;;
  esac
}

rule_exists() {
  local home_page="$1"
  local service_label="$2"

  IP="$MYIP" SERVICE_LABEL="$service_label" perl -0ne '
    BEGIN {
      $ip = $ENV{IP};
      $service_label = $ENV{SERVICE_LABEL};
    }

    while (m{<tr>.*?</tr>}sg) {
      $row = $&;
      $plain = $row;
      $plain =~ s/<[^>]+>/ /g;
      $plain =~ s/\s+/ /g;

      if (index($plain, $ip) >= 0 && index($plain, $service_label) >= 0) {
        exit 0;
      }
    }

    exit 1;
  ' <<< "$home_page"
}

# 1. Get current IP
MYIP=$(curl -s --connect-timeout 10 --max-time 30 https://api.ipify.org)
if [[ -z "$MYIP" ]]; then
  echo "ERROR: Could not determine public IP"
  exit 1
fi
echo "Current IP: $MYIP"

add_rules_for_host() {
  local host_name="$1"
  local base_url="$2"
  local password_file="$3"
  local password
  local cookie_jar
  local login_page
  local csrf
  local home_page
  local csrf2
  local user_id
  local service
  local service_label
  local http_code
  local response_file="/tmp/reflected_response_${host_name}.html"

  password=$(<"$password_file")
  cookie_jar=$(mktemp)

  rm -f "$cookie_jar"
  trap 'rm -f "${cookie_jar:-}"' RETURN

  echo
  echo "Host: $host_name"

  # 2. Fetch login page for CSRF token
  login_page=$(curl_silent -c "$cookie_jar" "$base_url/login")
  csrf=$(extract_csrf <<< "$login_page")
  if [[ -z "$csrf" ]]; then
    echo "ERROR: Could not extract CSRF token from $host_name login page"
    exit 1
  fi

  # 3. Login
  curl_silent -c "$cookie_jar" -b "$cookie_jar" \
    -X POST "$base_url/login" \
    --data-urlencode "csrfmiddlewaretoken=$csrf" \
    --data-urlencode "username=$USERNAME" \
    --data-urlencode "password=$password" \
    -H "Referer: $base_url/login" \
    -L -o /dev/null
  echo "Logged in to $host_name"

  for service in $SERVICES; do
    service_label=$(service_name "$host_name" "$service")

    # 4. Fetch home page
    home_page=$(curl_silent -c "$cookie_jar" -b "$cookie_jar" "$base_url/")

    if rule_exists "$home_page" "$service_label"; then
      echo "Firewall rule already exists for $MYIP on $host_name ($service_label)"
      continue
    fi

    # 5. Extract CSRF token and user ID
    csrf2=$(extract_csrf <<< "$home_page")
    user_id=$(extract_user_id <<< "$home_page")
    if [[ -z "$csrf2" || -z "$user_id" ]]; then
      echo "ERROR: Could not extract CSRF token or user ID from $host_name home page"
      exit 1
    fi

    # 6. Submit firewall rule
    http_code=$(curl_silent -c "$cookie_jar" -b "$cookie_jar" \
      -X POST "$base_url/" \
      --data-urlencode "csrfmiddlewaretoken=$csrf2" \
      --data-urlencode "user=$user_id" \
      --data-urlencode "source=$MYIP" \
      --data-urlencode "service=$service" \
      --data-urlencode "expires=$EXPIRES" \
      --data-urlencode "comment=$COMMENT" \
      -H "Referer: $base_url/" \
      -w "%{http_code}" -o "$response_file")

    if [[ "$http_code" != "200" && "$http_code" != "302" ]]; then
      echo "ERROR: Server returned HTTP $http_code for $host_name / $service_label"
      exit 1
    fi

    if grep -q 'class="errorlist"' "$response_file"; then
      echo "ERROR: Server rejected the firewall rule for $host_name / $service_label:"
      perl -0ne 'while (m{<ul class="errorlist">.*?<li>(.*?)</li>.*?</ul>}sg) { print " - $1\n" }' "$response_file"
      exit 1
    fi

    home_page=$(curl_silent -c "$cookie_jar" -b "$cookie_jar" "$base_url/")
    printf "%s" "$home_page" > "$response_file"

    if rule_exists "$home_page" "$service_label"; then
      echo "Firewall rule submitted for $MYIP on $host_name ($service_label, expires=${EXPIRES}h, comment=$COMMENT)"
    else
      echo "WARNING: Submission returned HTTP $http_code, but $MYIP / $service_label was not found in the $host_name rule list."
      echo "Response saved to $response_file"
    fi
  done
}

add_rules_for_host "ded4703" "https://ded4703.ded.reflected.net:8443" "$HOME/.reflected_pass"
add_rules_for_host "ded471" "https://ded471.ded.reflected.net:8443" "$HOME/.reflected_pass1"

#do not forget to create password 4703 .reflected_pass 4701 .reflected_pass1 in HOME directory
