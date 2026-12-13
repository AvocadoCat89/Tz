module Main where

import Control.Exception (IOException, try)
import Control.Monad (when)
import Data.Char (isAlphaNum)
import System.Directory (createDirectoryIfMissing)
import System.Environment (getArgs)
import System.Info (os)
import System.Exit (exitFailure)
import System.Process (callProcess)

import Analysis
import Attacks
import Model
import Practical
import Tree

main :: IO ()
main = do
    arguments <- getArgs
    case arguments of
        [] -> putStrLn "Оценка влияния атак на функциональную безопасность БАС" >> attackMenu
        ["--audit"] -> auditTelemetry
        ["--results", dir] -> auditTelemetry >> writeResults dir
        ["--export-all", dir] -> exportAll dir
        _ -> putStrLn "Аргументы: --audit | --results КАТАЛОГ | --export-all КАТАЛОГ" >> exitFailure

-- Номера атак в меню совпадают с номерами в отчёте.
-- Пункт 28 проверяет весь список без выбора отдельной атаки.
attackMenu :: IO ()
attackMenu = do
    putStrLn "\nВыберите атаку:"
    mapM_ (\(i, attack) -> putStrLn (show i ++ ". " ++ attackName attack))
        (zip [1 :: Int ..] allAttacks)
    putStrLn "28. Проверить все 27 атак (автоматический аудит всех моделей)"
    putStrLn "29. Проверить все телеметрические испытания"
    putStrLn "0. Выход"
    choice <- readChoice 29
    case choice of
        0 -> putStrLn "Завершение работы."
        28 -> printAllAudits >> attackMenu
        29 -> auditTelemetry >> attackMenu
        _ -> case atMay allAttacks (choice - 1) of
            Nothing -> attackMenu
            Just attack -> attackActions attack >> attackMenu

-- Пункты 1–8 выводят дерево в консоль. Экспорт использует те же фильтры,
-- поэтому в файлы попадают те же маршруты и вероятности.
attackActions :: Attack -> IO ()
attackActions attack = do
    putStrLn ("\nАтака: " ++ attackName attack)
    mapM_ putStrLn
        [ "1. Полное дерево"
        , "2. Дерево успешных конечных состояний БАС"
        , "3. Дерево отказов"
        , "4. Дерево парированных и ограниченных отказов"
        , "5. Отказы: катастрофические последствия"
        , "6. Отказы: аварийные последствия"
        , "7. Отказы: сложные последствия"
        , "8. Отказы: усложнение условий полёта"
        , "9. Расчёт уязвимости V и уровня защищённости"
        , "10. Все маршруты и их вероятности"
        , "11. Проверить корректность модели"
        , "12. SVG: полное дерево"
        , "13. SVG: успешные конечные состояния"
        , "14. SVG: отказы"
        , "15. SVG: парированные и ограниченные отказы"
        , "16. SVG: отказы по тяжести последствий"
        , "17. Параметры мониторинга и телеметрические испытания"
        , "0. Назад"
        ]
    choice <- readChoice 17
    when (choice /= 0) $ do
        case choice of
            1 -> printFiltered fullTree
            2 -> printFiltered success
            3 -> printFault failures
            4 -> printFault mitigated
            5 -> printFault (severityTree Catastrophic attack)
            6 -> printFault (severityTree Hazardous attack)
            7 -> printFault (severityTree Major attack)
            8 -> printFault (severityTree Minor attack)
            9 -> printRisk attack
            10 -> mapM_ (putStrLn . renderPath) (collectPaths (attackTree attack))
            11 -> printValidation attack
            12 -> saveAttackTree attack "full" "Полное дерево" fullTree
            13 -> saveAttackTree attack "successful" "Успешные конечные состояния" success
            14 -> saveAttackTree attack "failures" "Отказы" failures
            15 -> saveAttackTree attack "mitigated" "Парированные и ограниченные отказы" mitigated
            16 -> severityGraphics attack
            17 -> telemetryMenu attack
            _ -> pure ()
        -- После команды остаёмся в меню этой атаки. Пункт 0 возвращает к списку.
        attackActions attack
  where
    printFault = putStrLn . maybe "Подходящих маршрутов нет." (renderFaultRoutes attack)
    fullTree = Just (attackTree attack)
    success = successfulTree attack
    failures = failureTree attack
    mitigated = mitigatedTree attack

printFiltered :: Maybe EventTree -> IO ()
printFiltered = putStrLn . maybe "Подходящих маршрутов нет." renderTree

-- Вероятности успеха и отказа в сумме дают 1. Вероятность парирования
-- показываем отдельно. Ограничение может встречаться в обеих группах.
printRisk :: Attack -> IO ()
printRisk attack = do
    putStrLn ("R = " ++ formatNumber 2 (rankValue (attackRank attack)))
    printProbability "успешного конечного состояния" (successfulPaths attack)
    printProbability "парированного отказа, входит в успешные КС" (parriedPaths attack)
    printProbability "ограниченных последствий" (limitedPaths attack)
    printProbability "неуспешного конечного состояния" (failurePaths attack)
    putStrLn ("V = " ++ formatNumber 4 v)
    putStrLn ("Уровень защищённости: " ++ securityLevelLabel v)
  where
    v = calculateVulnerability attack
    printProbability name paths =
        putStrLn ("P(" ++ name ++ ") = " ++ formatNumber 4 (totalProbability paths))

-- Для выбранной атаки печатаем сводку и каждое найденное нарушение.
printValidation :: Attack -> IO ()
printValidation attack = do
    putStrLn ("Атака: " ++ attackName attack)
    putStrLn (auditSummary attack)
    case auditAttack attack of
        [] -> putStrLn "Проверка пройдена. Ошибок не обнаружено."
        errors -> mapM_ putStrLn errors

printAllAudits :: IO ()
printAllAudits = do
    putStrLn "\n================ АВТОМАТИЧЕСКАЯ ПРОВЕРКА ВСЕХ 27 АТАК ================"
    mapM_ (putStrLn . uncurry formatAuditLine) (zip [1 ..] allAttacks)
    case [(attackName attack, errors) | attack <- allAttacks, let errors = auditAttack attack, not (null errors)] of
        [] -> putStrLn "\nИТОГ: Все 27 моделей атак успешно прошли проверку (0 ошибок)."
        failed -> do
            putStrLn "\nОбнаружены ошибки:"
            mapM_ print failed

-- Graphviz требуется только для экспорта. Если просмотрщик не открыл файл,
-- готовый SVG остаётся в каталоге graphs.
saveAttackTree :: Attack -> String -> String -> Maybe EventTree -> IO ()
saveAttackTree attack suffix title tree = do
    createDirectoryIfMissing True "graphs"
    -- Имя файла связывает выбранную атаку с видом дерева. Те же имя и суффикс
    -- используются для DOT, который можно открыть отдельно, и готового SVG.
    let baseName = "graphs/" ++ safeFileName (attackName attack) ++ "_" ++ suffix
        dotFile = baseName ++ ".dot"
        svgFile = baseName ++ ".svg"
    writeFile dotFile (renderAttackDot attack title tree)
    result <- try (callProcess "dot" ["-Tsvg", dotFile, "-o", svgFile]) :: IO (Either IOException ())
    case result of
        Left _ -> putStrLn "\nГенерация SVG не удалась. Проверьте, что Graphviz доступен в PATH."
        Right () -> do
            case tree of
                Nothing -> putStrLn "Подходящих маршрутов нет. Сохранена карточка фильтра."
                Just _ -> pure ()
            putStrLn ("\nSVG создан: " ++ svgFile)
            when (os == "darwin") $ do
                opened <- try (callProcess "open" [svgFile]) :: IO (Either IOException ())
                case opened of
                    Left _ -> putStrLn "Файл можно открыть вручную из папки graphs."
                    Right () -> pure ()

-- У тяжести четыре варианта. Пустой результат тоже передаётся в экспорт,
-- чтобы рядом с другими схемами появилась карточка с пояснением.
severityGraphics :: Attack -> IO ()
severityGraphics attack = do
    putStrLn "\nВыберите тяжесть последствий отказа:"
    mapM_ putStrLn
        [ "1. Катастрофические (тяжёлые)"
        , "2. Аварийные"
        , "3. Сложные"
        , "4. Усложнение условий полёта"
        , "0. Назад"
        ]
    choice <- readChoice 4
    case choice of
        0 -> pure ()
        1 -> save Catastrophic "catastrophic" "Катастрофические последствия"
        2 -> save Hazardous "hazardous" "Аварийные последствия"
        3 -> save Major "major" "Сложные последствия"
        4 -> save Minor "minor" "Усложнение условий полёта"
        _ -> pure ()
  where
    save severity suffix title =
        saveAttackTree attack suffix ("Отказы · " ++ title) (severityTree severity attack)

safeFileName :: String -> String
safeFileName = map (\c -> if isAlphaNum c then c else '_')

readChoice :: Int -> IO Int
readChoice upper = askChecked "" (numberInRange 0 upper "Неверный номер.")

atMay :: [a] -> Int -> Maybe a
atMay xs index
    | index < 0 = Nothing
    | otherwise = case drop index xs of
        [] -> Nothing
        x : _ -> Just x
