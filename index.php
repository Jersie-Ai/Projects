<?php
session_start();
require_once __DIR__ . '/db.php';

$pdo = getPDO();
$isLoggedIn = isset($_SESSION['user_id']);
$userRole = $_SESSION['role'] ?? null;

// Ensure Users table exists (kept for compatibility with your current deployment)
try {
    $pdo->query('CREATE TABLE IF NOT EXISTS Users (
        user_id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        first_name VARCHAR(100) NOT NULL,
        last_name VARCHAR(100) NOT NULL,
        role ENUM("owner","employee","client") NOT NULL DEFAULT "client",
        member_id INT,
        employee_id INT,
        status ENUM("active","inactive") NOT NULL DEFAULT "active",
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        CONSTRAINT fk_users_member FOREIGN KEY (member_id)
            REFERENCES Members(member_id)
            ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT fk_users_employee FOREIGN KEY (employee_id)
            REFERENCES Employees(employee_id)
            ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB');
} catch (Exception $e) {
    // ignore
}

function redirect($page = 'dashboard', $message = '')
{
    $location = 'index.php?page=' . rawurlencode($page);
    if ($message !== '') {
        $location .= '&msg=' . rawurlencode($message);
    }
    header('Location: ' . $location);
    exit;
}

function isOwner(): bool
{
    return isset($_SESSION['role']) && $_SESSION['role'] === 'owner';
}

function isEmployee(): bool
{
    return isset($_SESSION['role']) && $_SESSION['role'] === 'employee';
}


function fetchAll($pdo, $sql, $params = [])
{
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function renderOptions($items, $idKey, $labelKey)
{
    foreach ($items as $item) {
        echo '<option value="' . htmlspecialchars((string)$item[$idKey]) . '">' . htmlspecialchars((string)$item[$labelKey]) . '</option>';
    }
}

function getBool($val): bool
{
    return filter_var($val, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) ?? false;
}


function requireRole($allowedRoles)
{
    global $userRole;
    if (!in_array($userRole, $allowedRoles, true)) {
        redirect('dashboard', 'Access denied.');
    }
}

$page = $_GET['page'] ?? ($isLoggedIn ? 'dashboard' : 'login');
$message = $_GET['msg'] ?? '';

// POST handlers
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $action = $_POST['action'] ?? '';

        // Login
        if ($action === 'login') {
            $email = $_POST['email'] ?? '';
            $password = $_POST['password'] ?? '';

            if (empty($email) || empty($password)) {
                $message = 'Email and password are required.';
            } else {
                $stmt = $pdo->prepare('SELECT * FROM Users WHERE email = ? AND status = "active"');
                $stmt->execute([$email]);
                $user = $stmt->fetch();

                if ($user && password_verify($password, $user['password_hash'])) {
                    $_SESSION['user_id'] = $user['user_id'];
                    $_SESSION['email'] = $user['email'];
                    $_SESSION['name'] = $user['first_name'] . ' ' . $user['last_name'];
                    $_SESSION['role'] = $user['role'];
                    $_SESSION['member_id'] = $user['member_id'];
                    $_SESSION['employee_id'] = $user['employee_id'];

                    redirect('dashboard', 'Welcome back!');
                } else {
                    $message = 'Invalid email or password.';
                }
            }

        // Sign Up
        } elseif ($action === 'signup') {
            $email = $_POST['email'] ?? '';
            $password = $_POST['password'] ?? '';
            $password_confirm = $_POST['password_confirm'] ?? '';
            $first_name = $_POST['first_name'] ?? '';
            $last_name = $_POST['last_name'] ?? '';

            // client by default
            $roleInput = $_POST['signup_role'] ?? 'client';
            $role = $roleInput === 'owner' ? 'owner' : ($roleInput === 'employee' ? 'employee' : 'client');

            if (empty($email) || empty($password) || empty($first_name) || empty($last_name)) {
                $message = 'All fields are required.';
            } elseif ($password !== $password_confirm) {
                $message = 'Passwords do not match.';
            } elseif (strlen($password) < 6) {
                $message = 'Password must be at least 6 characters.';
            } else {
                // NOTE: to keep this system simple, signup creates Users rows.
                // Owner/Employee accounts are allowed to be created by signup as well (based on your choice).
                // If you want owner/employee only created by existing owner later, we can lock it.
                try {
                    $stmt = $pdo->prepare('INSERT INTO Users (email, password_hash, first_name, last_name, role) VALUES (?, ?, ?, ?, ?)');
                    $stmt->execute([$email, password_hash($password, PASSWORD_BCRYPT), $first_name, $last_name, $role]);
                    redirect('login', 'Account created! Please log in.');
                } catch (Exception $e) {
                    $message = 'Email already registered.';
                }
            }

        // Logout
        } elseif ($action === 'logout') {
            session_destroy();
            redirect('login', 'Logged out successfully.');
        }

        // Owner-only sensitive management actions
        elseif ($isLoggedIn && ($userRole === 'owner')) {
            $pageNow = $page;
            switch ($action) {
                case 'add_employee':
                    $stmt = $pdo->prepare('INSERT INTO Employees (first_name, last_name, role, email, phone, hire_date, salary) VALUES (?, ?, ?, ?, ?, ?, ?)');
                    $stmt->execute([
                        $_POST['first_name'],
                        $_POST['last_name'],
                        $_POST['role'],
                        $_POST['email'] ?? null,
                        $_POST['phone'] ?? null,
                        $_POST['hire_date'],
                        $_POST['salary']
                    ]);
                    redirect($pageNow, 'Employee added successfully.');

                case 'add_attendance':
                    // Owner uses this for real-time monitoring.
                    // Allows inserting a row in Attendance table.
                    $stmt = $pdo->prepare('INSERT INTO Attendance (member_id, attendance_date, check_in_time, check_out_time, notes) VALUES (?, ?, ?, ?, ?)');
                    $stmt->execute([
                        (int)($_POST['member_id'] ?? 0),
                        $_POST['attendance_date'] ?? date('Y-m-d'),
                        $_POST['check_in_time'] ?? date('H:i:s'),
                        ($_POST['check_out_time'] ?? '') === '' ? null : $_POST['check_out_time'],
                        $_POST['notes'] ?? null,
                    ]);
                    redirect($pageNow, 'Attendance saved.');

                case 'delete_employee':
                    $stmt = $pdo->prepare('DELETE FROM Employees WHERE employee_id = ?');
                    $stmt->execute([$_POST['employee_id']]);
                    redirect($pageNow, 'Employee deleted successfully.');
                case 'add_product':
                    $stmt = $pdo->prepare('INSERT INTO Products (name, category, price, stock_quantity) VALUES (?, ?, ?, ?)');
                    $stmt->execute([$_POST['name'], $_POST['category'], $_POST['price'], $_POST['stock_quantity']]);
                    redirect($pageNow, 'Product added successfully.');
                case 'delete_product':
                    $stmt = $pdo->prepare('DELETE FROM Products WHERE product_id = ?');
                    $stmt->execute([$_POST['product_id']]);
                    redirect($pageNow, 'Product deleted successfully.');
                case 'add_equipment':
                    $stmt = $pdo->prepare('INSERT INTO Equipment (name, category, purchase_date, `condition`, location) VALUES (?, ?, ?, ?, ?)');
                    $stmt->execute([$_POST['name'], $_POST['category'], $_POST['purchase_date'], $_POST['condition'], $_POST['location']]);
                    redirect($pageNow, 'Equipment added successfully.');
                case 'delete_equipment':
                    $stmt = $pdo->prepare('DELETE FROM Equipment WHERE equipment_id = ?');
                    $stmt->execute([$_POST['equipment_id']]);
                    redirect($pageNow, 'Equipment deleted successfully.');
                case 'add_membership':
                    $stmt = $pdo->prepare('INSERT INTO Member_Membership (member_id, plan_id, start_date, end_date, status) VALUES (?, ?, ?, ?, ?)');
                    $stmt->execute([$_POST['member_id'], $_POST['plan_id'], $_POST['start_date'], $_POST['end_date'], $_POST['status']]);
                    redirect($pageNow, 'Membership added successfully.');
                case 'add_sales':
                    $stmt = $pdo->prepare('INSERT INTO Sales (member_id, employee_id, sale_date, total_amount) VALUES (?, ?, ?, ?)');
                    $stmt->execute([$_POST['member_id'], $_POST['employee_id'], $_POST['sale_date'], $_POST['total_amount']]);
                    $saleId = (int)$pdo->lastInsertId();
                    $stmt = $pdo->prepare('INSERT INTO Sale_Items (sale_id, product_id, quantity, price) VALUES (?, ?, ?, ?)');
                    $stmt->execute([$saleId, $_POST['product_id'], $_POST['quantity'], $_POST['price']]);
                    redirect($pageNow, 'Sale recorded successfully.');
                case 'assign_trainer':
                    $stmt = $pdo->prepare('INSERT INTO Trainer_Assignments (trainer_id, member_id, assigned_date, status, notes) VALUES (?, ?, ?, ?, ?)');
                    $stmt->execute([$_POST['trainer_id'], $_POST['member_id'], $_POST['assigned_date'], $_POST['status'], $_POST['notes'] ?? null]);
                    redirect($pageNow, 'Trainer assigned successfully.');
                default:
                    // ignore unknown action
                    redirect($pageNow, 'Unknown owner action.');
            }
        }

        // Non-owner POST actions are blocked (employees/clients are view-only in this task)
        elseif ($isLoggedIn) {
            redirect($page, 'Action not allowed for your role.');
        }

    } catch (Exception $e) {
        redirect($page, 'Error: ' . $e->getMessage());
    }
}

// Counts (owner only)
$navCounts = [];
if ($isLoggedIn && $userRole === 'owner') {
    $navCounts = [
        'employees' => (int)$pdo->query('SELECT COUNT(*) FROM Employees')->fetchColumn(),
        'members' => (int)$pdo->query('SELECT COUNT(*) FROM Members')->fetchColumn(),
        'products' => (int)$pdo->query('SELECT COUNT(*) FROM Products')->fetchColumn(),
        'equipment' => (int)$pdo->query('SELECT COUNT(*) FROM Equipment')->fetchColumn(),
        'memberships' => (int)$pdo->query('SELECT COUNT(*) FROM Member_Membership')->fetchColumn(),
        'sales' => (int)$pdo->query('SELECT COUNT(*) FROM Sales')->fetchColumn(),
        'attendance' => (int)$pdo->query('SELECT COUNT(*) FROM Attendance')->fetchColumn(),
        'trainers' => (int)$pdo->query('SELECT COUNT(*) FROM Trainer_Assignments')->fetchColumn(),
    ];
}

$pageActions = [
    'dashboard' => ['label' => 'Dashboard', 'href' => '?page=dashboard'],
    'accounts' => ['label' => 'Accounts', 'href' => '?page=accounts'],
    'employees' => ['label' => 'New Employee', 'href' => '?page=employees#add-employee'],
    'members' => ['label' => 'New Member', 'href' => '?page=members#add-member'],
    'products' => ['label' => 'New Product', 'href' => '?page=products#add-product'],
    'equipment' => ['label' => 'New Equipment', 'href' => '?page=equipment#add-equipment'],
    'memberships' => ['label' => 'New Membership', 'href' => '?page=memberships#add-membership'],
    'sales' => ['label' => 'Record Sale', 'href' => '?page=sales#record-sale'],
    'attendance' => ['label' => 'Log Attendance', 'href' => '?page=attendance#log-attendance'],
    'trainers' => ['label' => 'Assign Trainer', 'href' => '?page=trainers#assign-trainer'],
];

$currentAction = $pageActions[$page] ?? ['label' => 'Open Section', 'href' => '?page=' . rawurlencode($page)];

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Gym Management System</title>
    <style>
        :root {
            --bg: #f3f6fb;
            --surface: #ffffff;
            --primary: #1f497d;
            --primary-soft: #2f5ea8;
            --accent: #2e86de;
            --text: #222d38;
            --muted: #6b7a94;
            --border: rgba(34, 45, 56, 0.08);
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            min-height: 100vh;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--bg);
            color: var(--text);
        }
        header { background: var(--primary); color: #fff; padding: 24px 32px; }
        header h1 { margin: 0; font-size: 1.85rem; letter-spacing: -0.02em; }
        header p { margin: 8px 0 0; color: rgba(255, 255, 255, 0.75); max-width: 760px; line-height: 1.55; }
        nav {
            display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
            gap: 12px; padding: 18px 32px; background: #fff; border-bottom: 1px solid rgba(31, 73, 125, 0.1);
        }
        nav a {
            display: inline-flex; align-items: center; color: var(--primary); text-decoration: none; font-weight: 600;
            padding: 10px 14px; border-radius: 999px; transition: background 0.2s ease, color 0.2s ease;
        }
        nav a:hover, nav a.active { background: rgba(46, 134, 222, 0.12); color: var(--accent); }
        .nav-badge {
            display: inline-flex; min-width: 24px; height: 24px; align-items: center; justify-content: center;
            border-radius: 999px; background: rgba(46, 134, 222, 0.14); color: var(--primary);
            font-size: 0.75rem; font-weight: 700; margin-left: 8px; padding: 0 8px;
        }
        .nav-actions { margin-left: auto; display: flex; align-items: center; gap: 12px; }
        .nav-actions a {
            display: inline-flex; align-items: center; justify-content: center; text-decoration: none; color: #fff;
            background: var(--accent); border-radius: 999px; padding: 10px 18px;
            box-shadow: 0 8px 18px rgba(46, 134, 222, 0.18);
            transition: transform 0.2s ease, background 0.2s ease;
        }
        .nav-actions a:hover { background: #1f5eb8; transform: translateY(-1px); }
        main { max-width: 1200px; margin: 24px auto 40px; padding: 0 24px; }
        .page-title { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 16px; align-items: center; margin-bottom: 20px; }
        .page-title h2 { margin: 0; font-size: 1.8rem; }
        .alert { background: #e8f5ff; border: 1px solid #b6ddff; color: #1a4d7b; border-radius: 12px; padding: 16px 18px; margin-bottom: 24px; }
        .grid { display: grid; gap: 20px; }
        .metric-grid { grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }
        .metric-card { background: #eff6ff; border: 1px solid rgba(46, 134, 222, 0.18); border-radius: 18px; padding: 18px;
            box-shadow: inset 0 0 0 rgba(255,255,255,0.1); text-align: center; }
        .metric-card h3 { margin: 0 0 8px; font-size: 0.95rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
        .metric-card p { margin: 0; font-size: 2rem; font-weight: 700; color: var(--primary); }
        .card { background: var(--surface); border: 1px solid var(--border); border-radius: 20px; padding: 24px;
            box-shadow: 0 20px 60px rgba(31, 73, 125, 0.08); }
        .card h3 { margin-top: 0; margin-bottom: 18px; color: var(--primary); }
        table { width: 100%; border-collapse: collapse; background: var(--surface); border-radius: 14px; overflow: hidden; }
        thead { background: #f8faff; }
        th, td { padding: 14px 16px; text-align: left; border-bottom: 1px solid rgba(31, 73, 125, 0.08); }
        th { color: var(--primary); font-weight: 700; letter-spacing: 0.01em; }
        tr:hover { background: rgba(46, 134, 222, 0.04); }
        .form-row { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); margin-bottom: 18px; }
        input, select, textarea, button {
            width: 100%; border: 1px solid rgba(31, 73, 125, 0.16); border-radius: 12px; background: #fff; font: inherit;
            padding: 12px 14px; color: var(--text);
        }
        textarea { min-height: 120px; resize: vertical; }
        button { background: var(--accent); color: #fff; font-weight: 700; cursor: pointer; border: none; transition: background 0.2s ease; }
        button:hover { background: #1f5eb8; }
        .button-small { width: auto; padding: 12px 18px; }
        @media (max-width: 760px) {
            header, nav, main { padding-left: 16px; padding-right: 16px; }
            nav { justify-content: center; }
            .page-title { flex-direction: column; align-items: flex-start; }
        }
    </style>
</head>
<body>

<?php if (!$isLoggedIn && in_array($page, ['login', 'signup'], true)): ?>
    <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; background: linear-gradient(135deg, #1f497d 0%, #2e86de 100%); padding: 20px;">
        <div style="background: white; border-radius: 20px; box-shadow: 0 20px 60px rgba(31, 73, 125, 0.2); width: 100%; max-width: 420px; padding: 40px;">

            <?php if ($page === 'login'): ?>
                <h2 style="margin: 0 0 8px; color: var(--primary); text-align: center;">Welcome Back</h2>
                <p style="color: var(--muted); text-align: center; margin: 0 0 30px;">Sign in to your account</p>
                <?php if (!empty($message)): ?>
                    <div style="background: #fee; color: #c00; padding: 12px; border-radius: 8px; margin-bottom: 20px; font-size: 0.9rem;"><?php echo htmlspecialchars($message); ?></div>
                <?php endif; ?>
                <form method="post">
                    <input type="hidden" name="action" value="login">
                    <div style="margin-bottom: 18px;">
                        <input type="email" name="email" placeholder="Email address" required>
                    </div>
                    <div style="margin-bottom: 24px;">
                        <input type="password" name="password" placeholder="Password" required>
                    </div>
                    <button type="submit">Sign In</button>
                </form>
                <p style="text-align: center; color: var(--muted); margin-top: 20px;">Don't have an account? <a href="?page=signup" style="color: var(--accent); text-decoration: none; font-weight: 700;">Create one</a></p>

            <?php else: ?>
                <h2 style="margin: 0 0 8px; color: var(--primary); text-align: center;">Join Us</h2>
                <p style="color: var(--muted); text-align: center; margin: 0 0 30px;">Create your account to get started</p>
                <?php if (!empty($message)): ?>
                    <div style="background: #fee; color: #c00; padding: 12px; border-radius: 8px; margin-bottom: 20px; font-size: 0.9rem;"><?php echo htmlspecialchars($message); ?></div>
                <?php endif; ?>

                <form method="post">
                    <input type="hidden" name="action" value="signup">
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 18px;">
                        <input type="text" name="first_name" placeholder="First name" required>
                        <input type="text" name="last_name" placeholder="Last name" required>
                    </div>
                    <div style="margin-bottom: 18px;">
                        <input type="email" name="email" placeholder="Email address" required>
                    </div>
                    <div style="margin-bottom: 18px;">
                        <input type="password" name="password" placeholder="Password (min 6 characters)" required>
                    </div>
                    <div style="margin-bottom: 24px;">
                        <input type="password" name="password_confirm" placeholder="Confirm password" required>
                    </div>

                    <div class="form-row" style="grid-template-columns: 1fr; margin-bottom: 18px;">
                        <select name="signup_role" required>
                            <option value="client">Client (view membership)</option>
                            <option value="employee">Employee (view only in this version)</option>
                            <option value="owner">Owner (full access)</option>
                        </select>
                    </div>

                    <button type="submit">Create Account</button>
                </form>

                <p style="text-align: center; color: var(--muted); margin-top: 20px;">Already have an account? <a href="?page=login" style="color: var(--accent); text-decoration: none; font-weight: 700;">Sign in</a></p>

            <?php endif; ?>
        </div>
    </div>

<?php else: ?>

    <header>
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;">
            <div>
                <h1>Gym Management System</h1>
                <p>Welcome, <?php echo htmlspecialchars($_SESSION['name'] ?? 'User'); ?> (<?php echo htmlspecialchars((string)($userRole ?? '')); ?>)</p>
            </div>
            <form method="post" style="margin: 0;">
                <input type="hidden" name="action" value="logout">
                <button type="submit" style="background: rgba(255,255,255,0.2); color: white; border: none; padding: 10px 18px; border-radius: 999px; cursor: pointer; font-weight: 600;">Logout</button>
            </form>
        </div>
    </header>

    <nav>
        <?php if ($userRole === 'owner'): ?>
            <a href="?page=dashboard" class="<?php echo $page === 'dashboard' ? 'active' : ''; ?>">Dashboard</a>
            <a href="?page=accounts" class="<?php echo $page === 'accounts' ? 'active' : ''; ?>">Accounts</a>
            <a href="?page=employees" class="<?php echo $page === 'employees' ? 'active' : ''; ?>">Employees<?php if (!empty($navCounts['employees'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['employees']); ?></span><?php endif; ?></a>
            <a href="?page=members" class="<?php echo $page === 'members' ? 'active' : ''; ?>">Members<?php if (!empty($navCounts['members'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['members']); ?></span><?php endif; ?></a>

            <a href="?page=products" class="<?php echo $page === 'products' ? 'active' : ''; ?>">Products<?php if (!empty($navCounts['products'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['products']); ?></span><?php endif; ?></a>
            <a href="?page=equipment" class="<?php echo $page === 'equipment' ? 'active' : ''; ?>">Equipment<?php if (!empty($navCounts['equipment'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['equipment']); ?></span><?php endif; ?></a>
            <a href="?page=memberships" class="<?php echo $page === 'memberships' ? 'active' : ''; ?>">Memberships<?php if (!empty($navCounts['memberships'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['memberships']); ?></span><?php endif; ?></a>
            <a href="?page=sales" class="<?php echo $page === 'sales' ? 'active' : ''; ?>">Sales<?php if (!empty($navCounts['sales'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['sales']); ?></span><?php endif; ?></a>
            <a href="?page=attendance" class="<?php echo $page === 'attendance' ? 'active' : ''; ?>">Attendance<?php if (!empty($navCounts['attendance'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['attendance']); ?></span><?php endif; ?></a>
            <a href="?page=trainers" class="<?php echo $page === 'trainers' ? 'active' : ''; ?>">Trainers<?php if (!empty($navCounts['trainers'])): ?> <span class="nav-badge"><?php echo htmlspecialchars((string)$navCounts['trainers']); ?></span><?php endif; ?></a>
        <?php else: ?>
            <a href="?page=dashboard" class="<?php echo $page === 'dashboard' ? 'active' : ''; ?>">Dashboard</a>
            <a href="?page=membership" class="<?php echo $page === 'membership' ? 'active' : ''; ?>">My Membership</a>
            <a href="?page=attendance" class="<?php echo $page === 'attendance' ? 'active' : ''; ?>">My Attendance</a>
        <?php endif; ?>

        <div class="nav-actions">
            <a href="<?php echo htmlspecialchars($currentAction['href']); ?>"><?php echo htmlspecialchars($currentAction['label']); ?></a>
        </div>
    </nav>

    <main>
        <?php if (!empty($message)): ?>
            <div class="alert"><?php echo htmlspecialchars($message); ?></div>
        <?php endif; ?>

        <?php if ($userRole === 'owner'): ?>

            <?php if ($page === 'dashboard'): ?>
                <div class="page-title"><div><h2>Dashboard</h2><p>Gym operations overview and quick actions.</p></div></div>
                <div class="grid metric-grid">
                    <?php
                    $stats = [
                        'Employees' => 'SELECT COUNT(*) FROM Employees',
                        'Members' => 'SELECT COUNT(*) FROM Members',
                        'Products' => 'SELECT COUNT(*) FROM Products',
                        'Equipment' => 'SELECT COUNT(*) FROM Equipment',
                        'Sales' => 'SELECT COUNT(*) FROM Sales',
                    ];
                    foreach ($stats as $label => $sql):
                        $count = (int)$pdo->query($sql)->fetchColumn();
                    ?>
                        <div class="metric-card"><h3><?php echo htmlspecialchars($label); ?></h3><p><?php echo htmlspecialchars((string)$count); ?></p></div>
                    <?php endforeach; ?>
                </div>
                <div class="grid">
                    <div class="card"><h3>Quick Actions</h3>
                        <div class="form-row">
                            <a href="?page=employees#add-employee" class="button-small" style="background:#1f497d;color:#fff;text-align:center;display:block;text-decoration:none;padding:12px 18px;">Add Employee</a>
                            <a href="?page=members#add-member" class="button-small" style="background:#2e86de;color:#fff;text-align:center;display:block;text-decoration:none;padding:12px 18px;">Add Member</a>
                            <a href="?page=products#add-product" class="button-small" style="background:#5a8ed3;color:#fff;text-align:center;display:block;text-decoration:none;padding:12px 18px;">Add Product</a>
                        </div>
                    </div>
                </div>

                <?php else: ?>
                    <!-- Owner detailed pages: keep your original behavior by rendering simplified tables/forms only when needed -->
                    <?php if ($page === 'accounts'): ?>
                        <div class="page-title"><div><h2>Accounts</h2><p>Monitor all employee and client accounts.</p></div></div>
                        <div class="grid">
                            <div class="card">
                                <h3>Employees (Accounts)</h3>
                                <?php
                                    $empAccounts = fetchAll($pdo, 'SELECT u.user_id, u.email, u.first_name, u.last_name, e.employee_id, u.status FROM Users u JOIN Employees e ON u.employee_id = e.employee_id WHERE u.role = "employee" ORDER BY e.employee_id DESC');
                                ?>
                                <table>
                                    <thead><tr><th>User ID</th><th>Name</th><th>Email</th><th>Employee ID</th><th>Status</th></tr></thead>
                                    <tbody>
                                    <?php foreach ($empAccounts as $ua): ?>
                                        <tr>
                                            <td><?php echo htmlspecialchars((string)$ua['user_id']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['first_name'].' '.$ua['last_name']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['email']); ?></td>
                                            <td><?php echo htmlspecialchars((string)$ua['employee_id']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['status']); ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                    <?php if (empty($empAccounts)): ?>
                                        <tr><td colspan="5" style="text-align:center;color:var(--muted);">No employee accounts found.</td></tr>
                                    <?php endif; ?>
                                    </tbody>
                                </table>
                            </div>

                            <div class="card">
                                <h3>Clients (Accounts)</h3>
                                <?php
                                    $clientAccounts = fetchAll($pdo, 'SELECT u.user_id, u.email, u.first_name, u.last_name, m.member_id, u.status FROM Users u JOIN Members m ON u.member_id = m.member_id WHERE u.role = "client" ORDER BY m.member_id DESC');
                                ?>
                                <table>
                                    <thead><tr><th>User ID</th><th>Name</th><th>Email</th><th>Member ID</th><th>Status</th></tr></thead>
                                    <tbody>
                                    <?php foreach ($clientAccounts as $ua): ?>
                                        <tr>
                                            <td><?php echo htmlspecialchars((string)$ua['user_id']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['first_name'].' '.$ua['last_name']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['email']); ?></td>
                                            <td><?php echo htmlspecialchars((string)$ua['member_id']); ?></td>
                                            <td><?php echo htmlspecialchars($ua['status']); ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                    <?php if (empty($clientAccounts)): ?>
                                        <tr><td colspan="5" style="text-align:center;color:var(--muted);">No client accounts found.</td></tr>
                                    <?php endif; ?>
                                    </tbody>
                                </table>
                            </div>
                        </div>

                    <?php elseif ($page === 'members'): ?>
                    <div class="page-title"><div><h2>Members</h2><p>Manage member registrations.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Member List</h3>
                            <div style="margin-bottom: 16px;"><input type="text" placeholder="Search members..." id="search-input" style="width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 8px;" onkeyup="filterTable(this.value, 'mem-table')"></div>
                            <?php $members = fetchAll($pdo, 'SELECT * FROM Members ORDER BY member_id DESC'); ?>
                            <table id="mem-table"><thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Phone</th><th>Join Date</th><th>Gender</th><th>Actions</th></tr></thead><tbody>
                            <?php foreach ($members as $mem): ?>
                                <tr>
                                    <td><?php echo htmlspecialchars((string)$mem['member_id']); ?></td>
                                    <td><?php echo htmlspecialchars($mem['first_name'] . ' ' . $mem['last_name']); ?></td>
                                    <td><?php echo htmlspecialchars($mem['email']); ?></td>
                                    <td><?php echo htmlspecialchars($mem['phone']); ?></td>
                                    <td><?php echo htmlspecialchars($mem['join_date']); ?></td>
                                    <td><?php echo htmlspecialchars($mem['gender']); ?></td>
                                    <td>
                                        <form method="post" style="display:inline;" onsubmit="return confirm('Delete?');">
                                            <input type="hidden" name="action" value="delete_member">
                                            <input type="hidden" name="member_id" value="<?php echo htmlspecialchars((string)$mem['member_id']); ?>">
                                            <button type="submit" class="button-small">Delete</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table>
                        </div>
                        <div class="card"><h3 id="add-member">Add Member</h3>
                            <form method="post">
                                <input type="hidden" name="action" value="add_member">
                                <div class="form-row"><input type="text" name="first_name" placeholder="First name" required><input type="text" name="last_name" placeholder="Last name" required></div>
                                <div class="form-row"><input type="email" name="email" placeholder="Email"><input type="text" name="phone" placeholder="Phone"></div>
                                <div class="form-row"><input type="date" name="join_date" required><input type="date" name="date_of_birth"></div>
                                <select name="gender" style="margin-bottom: 18px;"><option value="Male">Male</option><option value="Female">Female</option><option value="Other" selected>Other</option></select>
                                <textarea name="address" placeholder="Address"></textarea>
                                <button type="submit">Add Member</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'attendance'): ?>
                    <div class="page-title"><div><h2>Attendance</h2><p>Monitor member check-ins.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Attendance Logs</h3>
                            <?php
                                $att = fetchAll(
                                    $pdo,
                                    'SELECT a.attendance_id, CONCAT(m.first_name, " ", m.last_name) AS member_name, a.attendance_date, a.check_in_time, a.check_out_time, a.notes
                                     FROM Attendance a
                                     JOIN Members m ON a.member_id = m.member_id
                                     ORDER BY a.attendance_id DESC'
                                );
                            ?>
                            <table><thead><tr><th>ID</th><th>Member</th><th>Date</th><th>In</th><th>Out</th><th>Notes</th></tr></thead><tbody>
                            <?php foreach ($att as $a): ?>
                                <tr>
                                    <td><?php echo htmlspecialchars((string)$a['attendance_id']); ?></td>
                                    <td><?php echo htmlspecialchars($a['member_name']); ?></td>
                                    <td><?php echo htmlspecialchars($a['attendance_date']); ?></td>
                                    <td><?php echo htmlspecialchars($a['check_in_time']); ?></td>
                                    <td><?php echo htmlspecialchars($a['check_out_time']); ?></td>
                                    <td><?php echo htmlspecialchars($a['notes']); ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table>
                        </div>

                        <div class="card" style="align-self:start">
                            <h3 id="log-attendance">Log Attendance (Real-time)</h3>
                            <?php
                                $memberOptions = fetchAll(
                                    $pdo,
                                    'SELECT member_id, CONCAT(first_name, " ", last_name) AS fullname FROM Members ORDER BY first_name'
                                );
                            ?>

                            <form method="post">
                                <input type="hidden" name="action" value="add_attendance">

                                <div class="form-row">
                                    <select name="member_id" required>
                                        <?php renderOptions($memberOptions, 'member_id', 'fullname'); ?>
                                    </select>
                                    <input type="date" name="attendance_date" value="<?php echo htmlspecialchars(date('Y-m-d')); ?>" required>
                                </div>

                                <div class="form-row">
                                    <input type="time" name="check_in_time" value="<?php echo htmlspecialchars(date('H:i')); ?>" required>
                                    <input type="time" name="check_out_time" placeholder="Check out time">
                                </div>

                                <textarea name="notes" placeholder="Notes (optional)"></textarea>

                                <div style="margin-top: 14px;"></div>
                                <button type="submit">Save Attendance</button>
                            </form>

                            <p style="color: var(--muted); font-size: 0.95rem; margin: 12px 0 0;">
                                Tip: keep Check-out empty for “currently inside” tracking.
                            </p>
                        </div>
                    </div>

                <?php elseif ($page === 'employees'): ?>
                    <div class="page-title"><div><h2>Employees</h2><p>Manage your staff.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Employee List</h3>
                            <?php $employees = fetchAll($pdo, 'SELECT * FROM Employees ORDER BY employee_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Email</th><th>Phone</th><th>Hire Date</th><th>Salary</th><th>Actions</th></tr></thead>
                                <tbody>
                                <?php foreach ($employees as $emp): ?>
                                    <tr>
                                        <td><?php echo (int)$emp['employee_id']; ?></td>
                                        <td><?php echo htmlspecialchars($emp['first_name'] . ' ' . $emp['last_name']); ?></td>
                                        <td><?php echo htmlspecialchars($emp['role']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$emp['email']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$emp['phone']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$emp['hire_date']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$emp['salary']); ?></td>
                                        <td>
                                            <form method="post" style="display:inline;" onsubmit="return confirm('Delete?');">
                                                <input type="hidden" name="action" value="delete_employee">
                                                <input type="hidden" name="employee_id" value="<?php echo (int)$emp['employee_id']; ?>">
                                                <button type="submit" class="button-small">Delete</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="add-employee">Add Employee</h3>
                            <form method="post">
                                <input type="hidden" name="action" value="add_employee">
                                <div class="form-row"><input type="text" name="first_name" placeholder="First name" required><input type="text" name="last_name" placeholder="Last name" required></div>
                                <div class="form-row">
                                    <select name="role" required>
                                        <option value="Trainer">Trainer</option>
                                        <option value="Receptionist">Receptionist</option>
                                        <option value="Manager">Manager</option>
                                    </select>
                                    <input type="email" name="email" placeholder="Email">
                                </div>
                                <div class="form-row"><input type="text" name="phone" placeholder="Phone"><input type="date" name="hire_date" required></div>
                                <input type="number" name="salary" step="0.01" placeholder="Salary" required style="margin-bottom: 18px;">
                                <button type="submit">Add Employee</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'products'): ?>
                    <div class="page-title"><div><h2>Products</h2><p>Manage inventory.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Product Catalog</h3>
                            <?php $products = fetchAll($pdo, 'SELECT * FROM Products ORDER BY product_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Name</th><th>Category</th><th>Price</th><th>Stock</th><th>Actions</th></tr></thead>
                                <tbody>
                                <?php foreach ($products as $prod): ?>
                                    <tr>
                                        <td><?php echo (int)$prod['product_id']; ?></td>
                                        <td><?php echo htmlspecialchars($prod['name']); ?></td>
                                        <td><?php echo htmlspecialchars($prod['category']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$prod['price']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$prod['stock_quantity']); ?></td>
                                        <td>
                                            <form method="post" style="display:inline;" onsubmit="return confirm('Delete?');">
                                                <input type="hidden" name="action" value="delete_product">
                                                <input type="hidden" name="product_id" value="<?php echo (int)$prod['product_id']; ?>">
                                                <button type="submit" class="button-small">Delete</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="add-product">Add Product</h3>
                            <form method="post">
                                <input type="hidden" name="action" value="add_product">
                                <div class="form-row"><input type="text" name="name" placeholder="Product name" required><select name="category" required>
                                    <option value="Supplement">Supplement</option>
                                    <option value="Clothing">Clothing</option>
                                    <option value="Drink">Drink</option>
                                </select></div>
                                <div class="form-row"><input type="number" name="price" step="0.01" placeholder="Price" required><input type="number" name="stock_quantity" placeholder="Stock" required></div>
                                <button type="submit">Add Product</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'equipment'): ?>
                    <div class="page-title"><div><h2>Equipment</h2><p>Track gym equipment.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Equipment List</h3>
                            <?php $equipment = fetchAll($pdo, 'SELECT * FROM Equipment ORDER BY equipment_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Name</th><th>Category</th><th>Condition</th><th>Location</th><th>Date</th><th>Actions</th></tr></thead>
                                <tbody>
                                <?php foreach ($equipment as $eq): ?>
                                    <tr>
                                        <td><?php echo (int)$eq['equipment_id']; ?></td>
                                        <td><?php echo htmlspecialchars($eq['name']); ?></td>
                                        <td><?php echo htmlspecialchars($eq['category']); ?></td>
                                        <td><?php echo htmlspecialchars($eq['condition']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$eq['location']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$eq['purchase_date']); ?></td>
                                        <td>
                                            <form method="post" style="display:inline;" onsubmit="return confirm('Delete?');">
                                                <input type="hidden" name="action" value="delete_equipment">
                                                <input type="hidden" name="equipment_id" value="<?php echo (int)$eq['equipment_id']; ?>">
                                                <button type="submit" class="button-small">Delete</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="add-equipment">Add Equipment</h3>
                            <form method="post">
                                <input type="hidden" name="action" value="add_equipment">
                                <div class="form-row"><input type="text" name="name" placeholder="Equipment name" required><select name="category" required>
                                    <option value="Cardio">Cardio</option>
                                    <option value="Strength">Strength</option>
                                    <option value="Free Weights">Free Weights</option>
                                </select></div>
                                <div class="form-row"><input type="date" name="purchase_date" required><select name="condition" required>
                                    <option value="New">New</option>
                                    <option value="Good">Good</option>
                                    <option value="Repair">Repair</option>
                                    <option value="Broken">Broken</option>
                                </select></div>
                                <input type="text" name="location" placeholder="Location" style="margin-bottom: 18px;">
                                <button type="submit">Add Equipment</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'memberships'): ?>
                    <div class="page-title"><div><h2>Memberships</h2><p>Manage member subscriptions.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Membership Records</h3>
                            <?php $memberships = fetchAll($pdo, 'SELECT mm.membership_id, CONCAT(m.first_name, " ", m.last_name) AS member_name, mp.plan_name, mm.start_date, mm.end_date, mm.status FROM Member_Membership mm JOIN Members m ON mm.member_id = m.member_id JOIN Membership_Plans mp ON mm.plan_id = mp.plan_id ORDER BY mm.membership_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Member</th><th>Plan</th><th>Start</th><th>End</th><th>Status</th></tr></thead>
                                <tbody>
                                <?php foreach ($memberships as $ms): ?>
                                    <tr>
                                        <td><?php echo (int)$ms['membership_id']; ?></td>
                                        <td><?php echo htmlspecialchars($ms['member_name']); ?></td>
                                        <td><?php echo htmlspecialchars($ms['plan_name']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$ms['start_date']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$ms['end_date']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$ms['status']); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="add-membership">Add Membership</h3>
                            <?php $memOpts = fetchAll($pdo, 'SELECT member_id, CONCAT(first_name, " ", last_name) AS fullname FROM Members ORDER BY first_name');
                            $planOpts = fetchAll($pdo, 'SELECT plan_id, plan_name FROM Membership_Plans ORDER BY plan_name'); ?>
                            <form method="post">
                                <input type="hidden" name="action" value="add_membership">
                                <div class="form-row"><select name="member_id" required><?php renderOptions($memOpts, 'member_id', 'fullname'); ?></select><select name="plan_id" required><?php renderOptions($planOpts, 'plan_id', 'plan_name'); ?></select></div>
                                <div class="form-row"><input type="date" name="start_date" required><input type="date" name="end_date" required></div>
                                <select name="status" required style="margin-bottom: 18px;">
                                    <option value="Active">Active</option>
                                    <option value="Expired">Expired</option>
                                    <option value="Cancelled">Cancelled</option>
                                </select>
                                <button type="submit">Add Membership</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'sales'): ?>
                    <div class="page-title"><div><h2>Sales</h2><p>Track transactions.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Sales Records</h3>
                            <?php $sales = fetchAll($pdo, 'SELECT s.sale_id, CONCAT(m.first_name, " ", m.last_name) AS member_name, CONCAT(e.first_name, " ", e.last_name) AS employee_name, s.sale_date, s.total_amount FROM Sales s JOIN Members m ON s.member_id = m.member_id JOIN Employees e ON s.employee_id = e.employee_id ORDER BY s.sale_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Member</th><th>Employee</th><th>Date</th><th>Total</th></tr></thead>
                                <tbody>
                                <?php foreach ($sales as $sl): ?>
                                    <tr>
                                        <td><?php echo (int)$sl['sale_id']; ?></td>
                                        <td><?php echo htmlspecialchars($sl['member_name']); ?></td>
                                        <td><?php echo htmlspecialchars($sl['employee_name']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$sl['sale_date']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$sl['total_amount']); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="record-sale">Record Sale</h3>
                            <?php $mOpts = fetchAll($pdo, 'SELECT member_id, CONCAT(first_name, " ", last_name) AS fullname FROM Members ORDER BY first_name');
                            $eOpts = fetchAll($pdo, 'SELECT employee_id, CONCAT(first_name, " ", last_name) AS fullname FROM Employees ORDER BY first_name');
                            $pOpts = fetchAll($pdo, 'SELECT product_id, name FROM Products ORDER BY name'); ?>
                            <form method="post">
                                <input type="hidden" name="action" value="add_sales">
                                <div class="form-row"><select name="member_id" required><?php renderOptions($mOpts, 'member_id', 'fullname'); ?></select><select name="employee_id" required><?php renderOptions($eOpts, 'employee_id', 'fullname'); ?></select></div>
                                <div class="form-row"><select name="product_id" required><?php renderOptions($pOpts, 'product_id', 'name'); ?></select><input type="number" name="quantity" placeholder="Qty" required></div>
                                <div class="form-row"><input type="number" name="price" step="0.01" placeholder="Price" required><input type="number" name="total_amount" step="0.01" placeholder="Total" required></div>
                                <input type="datetime-local" name="sale_date" required style="margin-bottom: 18px;">
                                <button type="submit">Record Sale</button>
                            </form>
                        </div>
                    </div>

                <?php elseif ($page === 'trainers'): ?>
                    <div class="page-title"><div><h2>Trainer Assignments</h2><p>Manage training sessions.</p></div></div>
                    <div class="grid">
                        <div class="card">
                            <h3>Assignments</h3>
                            <?php $asgn = fetchAll($pdo, 'SELECT ta.assignment_id, CONCAT(t.first_name, " ", t.last_name) AS trainer_name, CONCAT(m.first_name, " ", m.last_name) AS member_name, ta.assigned_date, ta.status, ta.notes FROM Trainer_Assignments ta JOIN Employees t ON ta.trainer_id = t.employee_id JOIN Members m ON ta.member_id = m.member_id ORDER BY ta.assignment_id DESC'); ?>
                            <table>
                                <thead><tr><th>ID</th><th>Trainer</th><th>Member</th><th>Date</th><th>Status</th><th>Notes</th></tr></thead>
                                <tbody>
                                <?php foreach ($asgn as $a): ?>
                                    <tr>
                                        <td><?php echo (int)$a['assignment_id']; ?></td>
                                        <td><?php echo htmlspecialchars($a['trainer_name']); ?></td>
                                        <td><?php echo htmlspecialchars($a['member_name']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$a['assigned_date']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$a['status']); ?></td>
                                        <td><?php echo htmlspecialchars((string)$a['notes']); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <div class="card">
                            <h3 id="assign-trainer">Assign Trainer</h3>
                            <?php $tOpts = fetchAll($pdo, 'SELECT employee_id, CONCAT(first_name, " ", last_name) AS fullname FROM Employees ORDER BY first_name');
                            $memOpts2 = fetchAll($pdo, 'SELECT member_id, CONCAT(first_name, " ", last_name) AS fullname FROM Members ORDER BY first_name'); ?>
                            <form method="post">
                                <input type="hidden" name="action" value="assign_trainer">
                                <div class="form-row"><select name="trainer_id" required><?php renderOptions($tOpts, 'employee_id', 'fullname'); ?></select><select name="member_id" required><?php renderOptions($memOpts2, 'member_id', 'fullname'); ?></select></div>
                                <input type="date" name="assigned_date" required style="margin-bottom: 18px;">
                                <select name="status" required style="margin-bottom: 18px;">
                                    <option value="Assigned">Assigned</option>
                                    <option value="Completed">Completed</option>
                                    <option value="Cancelled">Cancelled</option>
                                </select>
                                <textarea name="notes" placeholder="Notes"></textarea>
                                <button type="submit">Assign Trainer</button>
                            </form>
                        </div>
                    </div>

                <?php else: ?>
                    <div class="card"><h3>Section not implemented</h3><p>This page is not implemented yet.</p></div>
                <?php endif; ?>
            <?php endif; ?>

        <?php else: ?>
            <!-- employee/client: view-only -->
            <?php if ($page === 'dashboard'): ?>
                <div class="page-title"><div><h2>My Dashboard</h2><p>View your information.</p></div></div>
                <div class="grid">
                    <div class="card">
                        <h3>My Information</h3>
                        <p><strong>Name:</strong> <?php echo htmlspecialchars($_SESSION['name'] ?? 'User'); ?></p>
                        <p><strong>Email:</strong> <?php echo htmlspecialchars($_SESSION['email'] ?? ''); ?></p>
                        <p><strong>Role:</strong> <?php echo htmlspecialchars((string)($userRole ?? '')); ?></p>
                    </div>
            <div class="card">
                        <h3>Available</h3>
                        <ul style="margin: 0; padding-left: 20px;">
                            <li>My Membership</li>
                            <li>My Attendance</li>
                        </ul>
                    </div>

                </div>

            <?php elseif ($page === 'membership'): ?>
                <div class="page-title"><div><h2>My Membership</h2><p>View your membership status.</p></div></div>
                <div class="grid">
                    <div class="card" style="grid-column: 1/-1;">
                        <?php
                        $memberId = $_SESSION['member_id'] ?? null;
                        if (empty($memberId)) {
                            echo '<p style="color: var(--muted);">No member record linked to this account.</p>';
                        } else {
                            $rows = fetchAll($pdo, 'SELECT mm.membership_id, mp.plan_name, mm.start_date, mm.end_date, mm.status FROM Member_Membership mm JOIN Membership_Plans mp ON mm.plan_id = mp.plan_id WHERE mm.member_id = ? ORDER BY mm.membership_id DESC', [$memberId]);
                        }
                        ?>
                        <?php if (!empty($memberId)): ?>
                            <?php if (!empty($rows)): ?>
                                <table><thead><tr><th>ID</th><th>Plan</th><th>Start</th><th>End</th><th>Status</th></tr></thead><tbody>
                                <?php foreach ($rows as $r): ?>
                                    <tr>
                                        <td><?php echo htmlspecialchars((string)$r['membership_id']); ?></td>
                                        <td><?php echo htmlspecialchars($r['plan_name']); ?></td>
                                        <td><?php echo htmlspecialchars($r['start_date']); ?></td>
                                        <td><?php echo htmlspecialchars($r['end_date']); ?></td>
                                        <td><?php echo htmlspecialchars($r['status']); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                                </tbody></table>
                            <?php else: ?>
                                <p style="color: var(--muted);">No membership records yet.</p>
                            <?php endif; ?>
                        <?php endif; ?>
                    </div>
                </div>

            <?php elseif ($page === 'attendance'): ?>
                <div class="page-title"><div><h2>My Attendance</h2><p>View your check-in history.</p></div></div>
                <div class="grid">
                    <div class="card" style="grid-column: 1/-1;">
                        <?php
                        $memberId = $_SESSION['member_id'] ?? null;
                        $myAtt = [];
                        if (!empty($memberId)) {
                            $myAtt = fetchAll($pdo, 'SELECT attendance_date, check_in_time, check_out_time, notes FROM Attendance WHERE member_id = ? ORDER BY attendance_date DESC', [$memberId]);
                        }
                        ?>
                        <h3>Your Attendance Records</h3>
                        <?php if (empty($memberId)): ?>
                            <p style="color: var(--muted);">No member record linked to this account.</p>
                        <?php elseif (!empty($myAtt)): ?>
                            <table><thead><tr><th>Date</th><th>Check-In</th><th>Check-Out</th><th>Notes</th></tr></thead><tbody>
                            <?php foreach ($myAtt as $rec): ?>
                                <tr>
                                    <td><?php echo htmlspecialchars($rec['attendance_date']); ?></td>
                                    <td><?php echo htmlspecialchars($rec['check_in_time']); ?></td>
                                    <td><?php echo htmlspecialchars($rec['check_out_time']); ?></td>
                                    <td><?php echo htmlspecialchars($rec['notes']); ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table>
                        <?php else: ?>
                            <p style="color: var(--muted);">No attendance records yet.</p>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>

        <?php endif; ?>

    </main>

    <script>
        function filterTable(query, tableId) {
            const table = document.getElementById(tableId);
            if (!table) return;
            const rows = table.querySelectorAll('tbody tr');
            rows.forEach(row => {
                const text = row.textContent.toLowerCase();
                row.style.display = text.includes(query.toLowerCase()) ? '' : 'none';
            });
        }
    </script>

<?php endif; ?>
</body>
</html>

