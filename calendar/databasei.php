<?php
// HTTP-Only cookie to prevent session hijacking
ini_set("session.cookie_httponly", 1);

session_start();

// Configure session
if (!isset($_SESSION['token'])) $_SESSION['token'] = bin2hex(random_bytes(32));
session_name("MyCustomSession");

header("Content-Type: application/json"); // Since we are sending a JSON response here (not an HTML document), set the MIME Type to application/json
require 'database.php';


function register($mysqli, $username, $password){
        $result = array();
        // FILTER INPUT
        if (($username == "") || ($password == "")){
            $result['feedback'] = "Please enter a username and password to register.";
            return $result;
        }
        if( !preg_match('/^[\w_\-]+$/', $username) ){
            $result['feedback'] = "Invalid username.";
            return $result;
        }
        // https://stackoverflow.com/questions/8297995/filter-var-for-password
        // "[^27] There is no need for sanitizing your password as you need to hash it anyway." 
        // [END]
    
        // [ENSURE USERNAME IS FREE]
        $stmt = $mysqli->prepare("select username from credential");
        if(!$stmt){
            error_log("Query Prep Failed: %s\n", $mysqli->error);
            exit;
        }
        $stmt->execute(); $stmt->bind_result($UNIQUE_0_username);
        while($stmt->fetch()){
            if ($username == $UNIQUE_0_username){
                $result['feedback'] = "That username is already taken.";
                return $result;
            }
        }
        $stmt->close();
        // [END]
    
        // [Hash the password and insert new credential into database]
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $mysqli->prepare("insert into credential (username, hash) values (?, ?)");
        if (!$stmt){
            error_log("Query Prep Failed: %s\n", $mysqli->error);
        }
        $stmt->bind_param('ss', $username, $hash);$stmt->execute();
        $stmt->close();
        // [END]
        $result['feedback'] = "Registration successful... Log in.";
        return $result;
    
}

function login($mysqli, $username, $password){
    $result = array();
    // Get login information and inject into unique variables
    $stmt = $mysqli->prepare("select userid, username, hash from credential");
    if(!$stmt){
        error_log("Query Prep Failed: %s\n", $mysqli->error);
        exit;
    }
    $stmt->execute();
    $stmt->bind_result($UNIQUE_2_userid, $UNIQUE_0_username, $UNIQUE_1_hash);

    // Find matching user credentials
    while($stmt->fetch()){
        if (($username == $UNIQUE_0_username) && password_verify($password, $UNIQUE_1_hash)){
            // Log in.
            $_SESSION['username'] = $username;
            $_SESSION['userid'] = $UNIQUE_2_userid;
            $result['status'] = 'ok';
            $result['username'] = $_SESSION['username'];
            $result['userid'] = $UNIQUE_2_userid;
            unset($_SESSION['calendarid']);
            unset($_SESSION['calendarownerid']);
            unset($_SESSION['calendartitle']);
            $stmt->close();
            error_log(json_encode($_SESSION));
            return $result;
        }
    }
    $result['status'] = 'denied';
    $stmt->close();

    error_log(json_encode($_SESSION));
    unset($_SESSION['calendarid']);
    unset($_SESSION['calendarownerid']);
    unset($_SESSION['calendartitle']);
    return $result;
}

function logout(){
    if (!isset($_SESSION['userid'])){
        return;
    }
    unset($_SESSION['userid']);
    unset($_SESSION['username']);
}

function onLoad(){
    $result = array();
    $result['username'] = (isset($_SESSION['userid'])) ? $_SESSION['username'] : "Guest";
    $result['logged_in'] = (isset($_SESSION['userid']));
    $result['token'] = $_SESSION['token'];
    $result['userid'] = (isset($_SESSION['userid'])) ? $_SESSION['userid'] : -1;
    $result['calendarownerid'] = (isset($_SESSION['calendarownerid'])) ? $_SESSION['calendarownerid'] : -1;
    $result['calendartitle'] = (isset($_SESSION['calendartitle'])) ? $_SESSION['calendartitle'] : "Please Select a Calendar";

    return $result;
}


function add($mysqli, $title, $date, $time){
    if (!isset($_SESSION['calendarid'])) return "[Error] No calendar id selected.";
    // Update the current event with the set contents.
    $stmt = $mysqli->prepare("insert into event (ownerid, title, datetime, calendarid) values (?, ?, ?, ?)");
    //$stmt = $mysqli->prepare("insert into event (ownerid, title, datetime) values (0, 'Test', '2000-01-01 01:01')");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $datetime = new DateTime($date.' '.$time);
    $formattedDatetime = $datetime->format('Y-m-d H:i:s');
    $stmt->bind_param('issi', $_SESSION['userid'], $title, $formattedDatetime, $_SESSION['calendarid']);
    $stmt->execute();$stmt->close();return "success...";
}

function addCalendar($mysqli, $title){
    // Update the current event with the set contents.
    $stmt = $mysqli->prepare("insert into calendar (ownerid, title) values (?, ?)");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('is', $_SESSION['userid'], $title);
    $result=$stmt->execute();
    $calendarid = $mysqli->insert_id;
    $stmt->close();

    $stmt = $mysqli->prepare("insert into calendar_viewer values (?, ?)");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $calendarid, $_SESSION['userid']);
    $result=$stmt->execute();$stmt->close();
    return $result;
}


function save($mysqli, $id, $title, $date, $time){
    // Update the current event with the set contents.
    $stmt = $mysqli->prepare("update event set title=?, datetime=? where id=? and ownerid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $datetime = new DateTime($date.' '.$time);
    $formattedDatetime = $datetime->format('Y-m-d H:i:s');
    $stmt->bind_param('ssii', $title, $formattedDatetime, $id, $_SESSION['userid']);
    $stmt->execute();$stmt->close();
}

function saveCalendar($mysqli, $id, $title){
    // Update the current event with the set contents.
    $stmt = $mysqli->prepare("update calendar set title=? where id=? and ownerid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n".$mysqli->error); exit; }
    $datetime = new DateTime($date.' '.$time);
    $formattedDatetime = $datetime->format('Y-m-d H:i:s');
    $stmt->bind_param('sii', $title, $id, $_SESSION['userid']);
    $stmt->execute();$stmt->close();
}

function deleteCalendar($mysqli, $id){
    $stmt = $mysqli->prepare("delete from calendar where id=? and ownerid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $id, $_SESSION['userid']);
    $stmt->execute();$stmt->close();

    unset($_SESSION['calendarid']);
    unset($_SESSION['calendarownerid']);
    unset($_SESSION['calendartitle']);
    
}

function delete($mysqli, $id){
    $stmt = $mysqli->prepare("delete from event where id=? and ownerid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $id, $_SESSION['userid']);
    $stmt->execute();$stmt->close();
}

function get_users($mysqli){
    // requires: nothing
    $stmt = $mysqli->prepare("select username, userid from credential");
    if (!$stmt){ error_log("Query Prep Failed: %s\n".$mysqli->error); exit; }
    $stmt->execute();
    $result = $stmt->get_result();

    $users = array();
    while ($row = $result->fetch_assoc()){
        if ($row['username']=='root') continue;
        $users[] = $row;}
    $stmt->close();
    return $users;}

function get_calendar_viewers($mysqli){
    // requires: a calendar to be selected
    if (!isset($_SESSION['calendarid'])) return array();
    $stmt = $mysqli->prepare("select distinct username, viewerid from calendar_viewer join credential on viewerid=credential.userid where calendarid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n".$mysqli->error); exit; }
    $stmt->bind_param('i', $_SESSION['calendarid']); 
    $stmt->execute();
    $result = $stmt->get_result();

    $shares = array();
    while ($row = $result->fetch_assoc()){
        $shares[] = $row;}
    $stmt->close(); return $shares;
}

function add_calendar_viewer($mysqli, $viewerid){
    if (!isset($_SESSION['calendarid'])) return "[Error] No Calendar Selected";
    $stmt = $mysqli->prepare("insert into calendar_viewer values (?, ?)");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $_SESSION['calendarid'], $viewerid); $stmt->execute();
}

function remove_calendar_viewer($mysqli, $viewerid){
    if (!isset($_SESSION['calendarid'])) return "[Error] No Calendar Selected";
    if ($_SESSION['userid'] == $viewerid) return "[Error] Owner can always view calendar.";
    $stmt = $mysqli->prepare("delete from calendar_viewer where calendarid=? and viewerid=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $_SESSION['calendarid'], $viewerid); $stmt->execute();}

function add_event_viewer($mysqli, $viewerid){;}
function remove_event_viewer($mysqli, $viewerid){;}

function get_events($mysqli, $userid, $date){
    $events = array();
    if (isset($_SESSION['calendarid'])){
        // Ensure permission to view this calendar, provide info to get events on current calendar for selected date
        $stmt = $mysqli->prepare("select * from event join calendar_viewer on event.calendarid=calendar_viewer.calendarid where viewerid=? and DATE(datetime)=? and event.calendarid=?");
        if (!$stmt){ error_log("Query Prep Failed: %s\n".$mysqli->error); exit; }
        $stmt->bind_param('isi', $userid, $date, $_SESSION['calendarid']);
        $stmt->execute();
        $result = $stmt->get_result();

        $user_is_logged_in=isset($_SESSION['userid']);
        error_log($_SESSION['calendarownerid']);
        if ($user_is_logged_in && isset($_SESSION['calendarid']) && $userid==$_SESSION['calendarownerid']){
            $events[] = array("id"=>-1,"ownerid"=>-1,"title"=>"New Event", "datetime"=>"");}
        while ($row = $result->fetch_assoc()) {
            $row['title']=htmlentities($row['title']);//sanitize output for javascript
            $events[] = $row;}
        $stmt->close();}

    if (!$user_is_logged_in && count($events)==0){$events[] = array("id"=>-2,"ownerid"=>-2,"title"=>"No Events", "datetime"=>"");}
    return $events;
}

function get_event($mysqli, $id){
    $stmt = $mysqli->prepare("select * from event where id=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('i', $id);$stmt->execute();
    $result = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    
    return $result;
}

function selectCalendar($mysqli, $calendarID){
    $stmt = $mysqli->prepare("select * from calendar join calendar_viewer on id=calendar_viewer.calendarid where viewerid=? and id=?");
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('ii', $_SESSION['userid'], $calendarID);$stmt->execute();
    $result = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if ($result!=null){$_SESSION['calendarid']=$calendarID; $_SESSION['calendarownerid']=$result['ownerid'];$_SESSION['calendartitle']=$result['title'];return $result;}
    else {return "Error: Calendar by user ".$_SESSION["userid"]." not found.";}
}

function getCalendars($mysqli){
    $sql = <<<SQL
        select distinct * from calendar
        join credential on ownerid=credential.userid
        join calendar_viewer on id=calendar_viewer.calendarid
        where viewerid=?
SQL;
    $stmt = $mysqli->prepare($sql);
    if (!$stmt){ error_log("Query Prep Failed: %s\n", $mysqli->error); exit; }
    $stmt->bind_param('i', $_SESSION['userid']);$stmt->execute();
    $result = $stmt->get_result();

    $user_is_logged_in=isset($_SESSION['userid']);
    $calendars = array();
    if ($user_is_logged_in){
        $calendars[] = array("id"=>-1,"ownerid"=>-1,"title"=>"New Calendar");}
    while ($row = $result->fetch_assoc()) {
        $row['title']=htmlentities($row['title']);//sanitize output for javascript
        $calendars[] = $row;}
    if (!$user_is_logged_in && count($calendars)==0){$calendars[] = array("id"=>-2,"ownerid"=>-2,"title"=>"No Events");}
    return $calendars;
}

//Because you are posting the data via fetch(), php has to retrieve it elsewhere.
$json_str = file_get_contents('php://input');
//This will store the data into an associative array
$json_obj = json_decode($json_str, true);


// Check if json_decode was successful
if ($json_obj === null) {
    echo json_encode(array(
        "success" => false,
        "error" => "Invalid JSON input"
    ));
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    error_log(json_encode($json_obj));
    if (($json_obj['type']!='ONLOAD') && $json_obj['csrf_token']!=$_SESSION['token']){
        echo json_encode(array("success"=>false,
        "error" => "Invalid CSRF token."));
        exit;
    }
}

switch($json_obj['type']){
    case "SAVE":
        if ($json_obj['id'] == ""){
            $result = add($mysqli, $json_obj['title'], $json_obj['date'], $json_obj['time']);}
        else{
            save($mysqli, $json_obj['id'], $json_obj['title'], $json_obj['date'], $json_obj['time']);}
        break;
    case "DELETE": 
        delete($mysqli, $json_obj['id']);break;

    case "GET_SINGLE":
        $result = get_event($mysqli, $json_obj['id']);break;
    case "GET":
        // change 0 to $_SESSION['userid'] later
        $result = get_events($mysqli, $_SESSION['userid'], $json_obj['date']);break;
    
    case "LOGIN":
        $result = login($mysqli, $json_obj['username'], $json_obj['password']);
        break;
    case "REGISTER":
        $result = register($mysqli, $json_obj['username'], $json_obj['password']);
        break;
    case "LOGOUT":
        $result = logout();
        break;
    case "ONLOAD":
        $result = onLoad();break;
    case "GET_CALENDARS":
        $result = getCalendars($mysqli);break;
    case "SELECT_CALENDAR":
        $result = selectCalendar($mysqli, $json_obj['id']);break;
    case "SAVE_CALENDAR":
        if ($json_obj['id']==""){$result = addCalendar($mysqli, $json_obj['title']);}
        else {$result = saveCalendar($mysqli, $json_obj['id'], $json_obj['title']);}
        break;
    case "DELETE_CALENDAR":
        $result = deleteCalendar($mysqli, $json_obj['id']);break;
    case "SHARE_CALENDAR":
        $result = add_calendar_viewer($mysqli, $json_obj['id']);break;
    case "UNSHARE_CALENDAR":
        $result = remove_calendar_viewer($mysqli, $json_obj['id']);break;
    case "GET_USERS":
        $result = get_users($mysqli);break;
    case "GET_CALENDAR_VIEWERS":
        $result = get_calendar_viewers($mysqli);break;
    }

echo json_encode(array(
    "success" => true,
    "result" => $result
));

?>