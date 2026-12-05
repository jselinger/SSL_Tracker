<?php
require_once __DIR__ . '/bootstrap.php';

// Only User ID 1 can access this page.
require_user_management_access();

$message = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    check_csrf();

    $action = $_POST['action'] ?? '';

    try {

        // Update user account.
        if ($action === 'update') {

            $id = (int)($_POST['id'] ?? 0);
            $name = trim($_POST['name'] ?? '');
            $email = strtolower(trim($_POST['email'] ?? ''));
            $active = isset($_POST['active']) ? 1 : 0;
            $role = isset($_POST['is_admin']) ? 'admin' : 'user';

            if (
                $id < 1 ||
                $name === '' ||
                !filter_var($email, FILTER_VALIDATE_EMAIL)
            ) {
                throw new Exception(
                    'Please enter a valid name and email.'
                );
            }

            // User ID 1 cannot be disabled or demoted.
            if ($id === 1) {
                $active = 1;
                $role = 'admin';
            }

            // Check for duplicate email addresses.
            $stmt = $pdo->prepare("
                SELECT id
                FROM SSLT_users
                WHERE email = ?
                AND id <> ?
            ");

            $stmt->execute([$email, $id]);

            if ($stmt->fetch()) {
                throw new Exception(
                    'This email address is already in use.'
                );
            }

            // Update user record.
            $stmt = $pdo->prepare("
                UPDATE SSLT_users
                SET name = ?,
                    email = ?,
                    is_active = ?,
                    role = ?
                WHERE id = ?
            ");

            $stmt->execute([
                $name,
                $email,
                $active,
                $role,
                $id
            ]);

            // Update current session if editing own account.
            if ($id === (int)user()['id']) {

                $_SESSION['user']['name'] = $name;
                $_SESSION['user']['email'] = $email;
                $_SESSION['user']['role'] = $role;
            }

            $message = 'User updated successfully.';
        }

        // Reset user password.
        elseif ($action === 'password') {

            $id = (int)($_POST['id'] ?? 0);
            $password = $_POST['password'] ?? '';

            if ($id < 1 || strlen($password) < 12) {
                throw new Exception(
                    'Password must be at least 12 characters.'
                );
            }

            $hash = password_hash(
                $password,
                PASSWORD_DEFAULT
            );

            $stmt = $pdo->prepare("
                UPDATE SSLT_users
                SET password_hash = ?
                WHERE id = ?
            ");

            $stmt->execute([$hash, $id]);

            $message = 'Password reset successfully.';
        }

        else {
            throw new Exception('Invalid action.');
        }

    } catch (PDOException $e) {

        error_log($e->getMessage());

        $error = 'A database error occurred.';

    } catch (Exception $e) {

        $error = $e->getMessage();
    }
}


// Retrieve all registered users.
$stmt = $pdo->query("
    SELECT
        id,
        name,
        email,
        is_active,
        role,
        email_verified_at,
        created_at
    FROM SSLT_users
    ORDER BY id ASC
");

$users = $stmt->fetchAll(PDO::FETCH_ASSOC);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1">

    <title>User Management</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .user-container {
            max-width: 1100px;
            margin: 30px auto;
            padding: 20px;
        }

        .user-card {
            background: white;
            border: 1px solid #ddd;
            border-radius: 8px;
            padding: 18px;
            margin-bottom: 15px;
        }

        .user-grid {
            display: grid;
            grid-template-columns:
                repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px;
        }

        .user-card label {
            display: block;
            font-size: 13px;
            margin-bottom: 5px;
            font-weight: bold;
        }

        .user-card input[type=text],
        .user-card input[type=email],
        .user-card input[type=password] {
            width: 100%;
            padding: 9px;
            box-sizing: border-box;
        }

        .user-actions {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 15px;
            align-items: center;
        }

        .user-meta {
            color: #777;
            font-size: 12px;
            margin-bottom: 12px;
        }

        .message {
            padding: 12px;
            background: #e8f5e9;
            color: #216e39;
            margin-bottom: 15px;
            border-radius: 5px;
        }

        .error {
            padding: 12px;
            background: #ffebee;
            color: #b71c1c;
            margin-bottom: 15px;
            border-radius: 5px;
        }

        .status-active {
            color: #218838;
            font-weight: bold;
        }

        .status-disabled {
            color: #dc3545;
            font-weight: bold;
        }

        .primary-admin {
            color: #0056b3;
            font-weight: bold;
        }

        .navigation {
            margin-bottom: 20px;
        }

        .navigation a {
            margin-right: 15px;
        }

        .user-card hr {
            border: 0;
            border-top: 1px solid #ddd;
            margin: 20px 0;
        }

    </style>

</head>

<body>

<div class="user-container">

    <div class="navigation">
        <a href="index.php">Dashboard</a>
        <a href="certificates.php">Certificates</a>
        <a href="logout.php">Sign out</a>
    </div>

    <h1>User Management</h1>

    <p>Manage registered application accounts.</p>

    <p>
        Total registered users:
        <strong><?= count($users) ?></strong>
    </p>


    <?php if ($message): ?>

        <div class="message">
            <?= h($message) ?>
        </div>

    <?php endif; ?>


    <?php if ($error): ?>

        <div class="error">
            <?= h($error) ?>
        </div>

    <?php endif; ?>


    <?php foreach ($users as $u): ?>

        <?php
        $userId = (int)$u['id'];
        $isPrimaryAdmin = $userId === 1;
        $isActive = (int)$u['is_active'] === 1;
        $isAdmin = $u['role'] === 'admin';
        ?>

        <div class="user-card">

            <div class="user-meta">

                User ID: <?= $userId ?>

                |

                Created:
                <?= h($u['created_at'] ?? '') ?>

                |

                <?= $u['email_verified_at']
                    ? 'Email verified'
                    : 'Email not verified' ?>

                |

                Role: <?= h($u['role']) ?>

                |

                <?php if ($isActive): ?>

                    <span class="status-active">
                        Active
                    </span>

                <?php else: ?>

                    <span class="status-disabled">
                        Disabled
                    </span>

                <?php endif; ?>

            </div>


            <!-- Update user form -->

            <form method="post">

                <input type="hidden"
                       name="csrf"
                       value="<?= h(csrf()) ?>">

                <input type="hidden"
                       name="action"
                       value="update">

                <input type="hidden"
                       name="id"
                       value="<?= $userId ?>">

                <div class="user-grid">

                    <div>

                        <label>Name</label>

                        <input type="text"
                               name="name"
                               value="<?= h($u['name']) ?>"
                               required>

                    </div>

                    <div>

                        <label>Email</label>

                        <input type="email"
                               name="email"
                               value="<?= h($u['email']) ?>"
                               required>

                    </div>

                </div>


                <div class="user-actions">

                    <label>

                        <input type="checkbox"
                               name="active"
                               value="1"
                               <?= $isActive ? 'checked' : '' ?>
                               <?= $isPrimaryAdmin
                                   ? 'disabled'
                                   : '' ?>>

                        Active

                    </label>


                    <label>

                        <input type="checkbox"
                               name="is_admin"
                               value="1"
                               <?= $isAdmin ? 'checked' : '' ?>
                               <?= $isPrimaryAdmin
                                   ? 'disabled'
                                   : '' ?>>

                        Administrator

                    </label>


                    <?php if ($isPrimaryAdmin): ?>

                        <span class="primary-admin">
                            Primary administrator
                        </span>

                    <?php endif; ?>

                </div>


                <div class="user-actions">

                    <button type="submit">
                        Save User
                    </button>

                </div>

            </form>


            <hr>


            <!-- Password reset form -->

            <form method="post"
                  onsubmit="return confirm(
                      'Are you sure you want to reset this password?'
                  );">

                <input type="hidden"
                       name="csrf"
                       value="<?= h(csrf()) ?>">

                <input type="hidden"
                       name="action"
                       value="password">

                <input type="hidden"
                       name="id"
                       value="<?= $userId ?>">

                <div class="user-grid">

                    <div>

                        <label>Reset Password</label>

                        <input type="password"
                               name="password"
                               minlength="12"
                               autocomplete="new-password"
                               placeholder="New password"
                               required>

                    </div>

                </div>


                <div class="user-actions">

                    <button type="submit">
                        Reset Password
                    </button>

                </div>

            </form>

        </div>

    <?php endforeach; ?>


    <?php if (empty($users)): ?>

        <p>No registered users found.</p>

    <?php endif; ?>

</div>

</body>

</html>
